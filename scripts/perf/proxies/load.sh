#!/usr/bin/env bash
# One measurement from the client, as a JSON line:
#   load.sh <label> h1 <path> <connections>     wrk, HTTP/1.1 keep-alive over TLS
#   load.sh <label> tls <path> <connections>    wrk, a new TCP+TLS connection a request
#   load.sh <label> h2 <path> <connections>     h2load, HTTP/2, 10 streams each
#   load.sh <label> waf <fixture> <connections> wrk, a WAF request (fixtures/<name>.lua)
#   load.sh <label> rate <path> <rps>           wrk2 at a fixed rate (latency)
#   load.sh <label> upload <bytes> <connections> wrk, POSTs of a body of <bytes>
#   load.sh <label> slow <ms> <connections>     wrk, /slow?ms=<ms> (a slow upstream)
#   load.sh <label> mpupload <bytes> <conns>    wrk, the same as a multipart file upload
#   load.sh <label> form <bytes> <connections>  wrk, a urlencoded form POST of about <bytes>
#   load.sh <label> json <bytes> <connections>  wrk, a JSON POST of about <bytes>
#                                               (fields of ordinary words; the WAF's body cost)
#   load.sh <label> probe <path> <rps>          wrk2 at a fixed rate, a new connection a
#                                               request, no warm-up (attack.sh's legitimate
#                                               traffic)
# WARMUP (5) s of warm-up, then SECS (30) s measured.
set -euo pipefail
label=$1 kind=$2 what=$3 n=$4
target=${TARGET:?TARGET: the proxy host} secs=${SECS:-30} threads=${THREADS:-16} warmup=${WARMUP:-5}
[[ "$label" =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo "invalid label: $label" >&2; exit 2; }
[[ "$n" =~ ^[0-9]+$ ]] || { echo "invalid n: $n" >&2; exit 2; }
[[ "$secs" =~ ^[0-9]+$ ]] || { echo "invalid SECS: $secs" >&2; exit 2; }
[[ "$warmup" =~ ^[1-9][0-9]*$ ]] || { echo "invalid WARMUP: $warmup" >&2; exit 2; }
[[ "$threads" =~ ^[0-9]+$ ]] || { echo "invalid THREADS: $threads" >&2; exit 2; }
[[ "$target" =~ ^[a-zA-Z0-9.:-]+$ ]] || { echo "invalid TARGET: $target" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ulimit -n 1000000
report() { # the wrk script that prints the summary as JSON
cat <<'LUA'
done = function(summary, latency, requests)
  local e = summary.errors
  io.write(string.format('{"requests":%d,"seconds":%.3f,"errors":%d,"non2xx":%d,"p50_us":%d,"p90_us":%d,"p99_us":%d,"p999_us":%d}\n',
    summary.requests, summary.duration / 1e6, e.connect + e.read + e.write + e.timeout, e.status,
    latency:percentile(50), latency:percentile(90), latency:percentile(99), latency:percentile(99.9)))
end
LUA
}
script=$(mktemp --suffix=.lua)
trap 'rm -f "$script"' EXIT
url="https://$target"
case $kind in
  h1|tls|h2|rate|probe)
    [[ "$what" =~ ^/[a-zA-Z0-9._/?=\&%-]*$ ]] || { echo "invalid path: $what" >&2; exit 2; }
    report > "$script"; path=$what ;;
  waf)
    [[ "$what" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid fixture: $what" >&2; exit 2; }
    { cat "$HERE/fixtures/$what.lua"; report; } > "$script"; path=/ ;;
  upload)
    [[ "$what" =~ ^[0-9]+$ ]] || { echo "invalid byte count: $what" >&2; exit 2; }
    { printf 'wrk.method = "POST"\nwrk.headers["Content-Type"] = "application/octet-stream"\n'
      printf 'wrk.body = string.rep("u", %d)\n' "$what"; report; } > "$script"; path=/upload ;;
  mpupload)
    [[ "$what" =~ ^[0-9]+$ ]] || { echo "invalid byte count: $what" >&2; exit 2; }
    { printf 'wrk.method = "POST"\nwrk.headers["Content-Type"] = "multipart/form-data; boundary=XbenchX"\n'
      printf 'wrk.body = "--XbenchX\\r\\nContent-Disposition: form-data; name=\\"file\\"; filename=\\"data.bin\\"\\r\\n'
      printf 'Content-Type: application/octet-stream\\r\\n\\r\\n" .. string.rep("u", %d) .. "\\r\\n--XbenchX--\\r\\n"\n' "$what"
      report; } > "$script"; path=/upload ;;
  slow)
    [[ "$what" =~ ^[0-9]+$ ]] || { echo "invalid slow ms: $what" >&2; exit 2; }
    report > "$script"; path="/slow?ms=$what" ;;
  form|json)
    [[ "$what" =~ ^[0-9]+$ ]] || { echo "invalid body size: $what" >&2; exit 2; }
    { cat <<LUA
local words = {"alpha", "order", "delivery", "customer", "note", "please", "call", "before", "the", "weekend"}
local parts, size, i = {}, 0, 0
while size < $what do
  i = i + 1
  local v = words[i % #words + 1] .. " " .. words[(i * 7) % #words + 1] .. " " .. i
  local p = ("$kind" == "form") and ("field" .. i .. "=" .. v:gsub(" ", "+")) or ('"field' .. i .. '":"' .. v .. '"')
  parts[#parts + 1] = p
  size = size + #p + 1
end
wrk.method = "POST"
if "$kind" == "form" then
  wrk.headers["Content-Type"] = "application/x-www-form-urlencoded"
  wrk.body = table.concat(parts, "&")
else
  wrk.headers["Content-Type"] = "application/json"
  wrk.body = "{" .. table.concat(parts, ",") .. "}"
end
LUA
      report; } > "$script"; path=/submit ;;
  *) echo "unknown kind: $kind" >&2; exit 2 ;;
esac
start=$(date +%s.%N)
case $kind in
  h1|tls|waf|upload|mpupload|slow|form|json)
    extra=(); [ "$kind" = tls ] && extra=(-H "Connection: close")
    [ "$kind" = slow ] && extra=(--timeout 20s)
    wrk -t"$threads" -c"$n" -d"${warmup}s" -H 'Host: bench.test' "${extra[@]}" -s "$script" "$url$path" > /dev/null 2>&1 || true
    start=$(date +%s.%N)
    out=$(wrk -t"$threads" -c"$n" -d"${secs}s" -H 'Host: bench.test' "${extra[@]}" -s "$script" "$url$path" | tail -1) ;;
  rate)
    wrk2 -t"$threads" -c128 -d"${warmup}s" -R"$n" -H 'Host: bench.test' -s "$script" "$url$path" > /dev/null 2>&1 || true
    start=$(date +%s.%N)
    out=$(wrk2 -t"$threads" -c128 -d"${secs}s" -R"$n" -H 'Host: bench.test' -s "$script" "$url$path" | tail -1) ;;
  probe)
    out=$(wrk2 -t4 -c32 -d"${secs}s" -R"$n" --timeout 5s -H 'Host: bench.test' -H 'Connection: close' \
      -s "$script" "$url$path" | tail -1) ;;
  h2)
    h2load -c"$n" -m10 -t"$threads" -D"$warmup" "$url$what" > /dev/null 2>&1 || true
    start=$(date +%s.%N)
    raw=$(h2load -c"$n" -m10 -t"$threads" -D"$secs" "$url$what")
    done=$(echo "$raw" | awk '/^requests:/ { print $8 }')
    failed=$(echo "$raw" | awk '/^requests:/ { print $10 + $14 }')
    mean=$(echo "$raw" | awk '/^time for request:/ { print $6 }')
    to_us() { case $1 in *us) echo "${1%us}";; *ms) awk -v v="${1%ms}" 'BEGIN { printf "%d", v * 1000 }';; *s) awk -v v="${1%s}" 'BEGIN { printf "%d", v * 1000000 }';; esac; }
    out=$(printf '{"requests":%d,"seconds":%d,"errors":%d,"non2xx":0,"mean_us":%s}' "$done" "$secs" "$failed" "$(to_us "$mean")") ;;
esac
end=$(date +%s.%N)
rm -f "$script"
echo "$out" | jq -c --arg label "$label" --arg kind "$kind" --arg what "$what" --argjson n "$n" \
  --argjson start "$start" --argjson end "$end" \
  '. + {label: $label, kind: $kind, what: $what, n: $n, start: $start, end: $end, rps: (.requests / .seconds | floor)}'
