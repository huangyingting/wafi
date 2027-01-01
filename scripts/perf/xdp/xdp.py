#!/usr/bin/env python3
"""The XDP guard under floods, on a rig (docs/benchmarks/results/xdp.md):
the rig's proxy runs wafi-gateway with the guard (xdp-gateway.sh), its
client floods it with trafgen (attack.sh), and its backend is both the
upstream (backend.sh) and the legitimate client (wrk), so that a flood's
source is never the legitimate one; each scenario with the guard on and
off. It runs in a rig job, on the rig's client, and drives the three hosts
over SSH (scripts/perf/proxies/hosts.sh's variables):

  scripts/dev/machine run --class rig --priority measure --results xdp-results \
    -- scripts/perf/xdp/xdp.py xdp-results

It builds this tree's wafi-gateway (WAFI_BIN names another) and installs
the hosts first. Results in <out dir>/xdp.json.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
HOSTS = {}
for role in ("proxy", "client", "backend"):
    ip = os.environ.get(f"WAFI_RIG_{role.upper()}", "")
    if not ip:
        sys.exit(f"no WAFI_RIG_{role.upper()}: run this in a rig job (scripts/dev/machine run --class rig -- ...)")
    HOSTS[role] = ip
GW, ATTACKER, BACKEND = HOSTS["proxy"], HOSTS["client"], HOSTS["backend"]


def run(role: str, script: str, files: tuple[str, ...] = (), timeout: int = 1800) -> str:
    """Run a shell script as root on a rig host (with some of this
    directory's files in /tmp/bench); its output."""
    host = HOSTS[role]
    # The gateway through the backend: a ban of the client's address (the
    # flood's source) drops the client's own packets at the guard.
    jump = ["-J", BACKEND] if role == "proxy" else []
    if files:
        subprocess.run(["ssh", *jump, "-n", host, "mkdir -p /tmp/bench"], check=True)
        subprocess.run(["scp", *jump, "-q", *[f if os.path.isabs(f) else os.path.join(HERE, f) for f in files],
                        f"{host}:/tmp/bench/"], check=True)
    p = subprocess.run(["ssh", *jump, host, "sudo bash -s"], input=script, capture_output=True, text=True,
                       timeout=timeout)
    if p.returncode != 0:
        print(f"{role}: exit {p.returncode}: {p.stderr.strip()[-500:]}", file=sys.stderr)
    return p.stdout.strip()


# Azure's virtual gateway: every VM's next hop has this MAC.
NEXT_HOP = "12:34:56:78:9a:bc"

FLOODS = {
    # One flow (fixed ports): the packet rate Azure passes, all dropped.
    "udp-one-flow": "udp(sp=40000, dp=9)",
    "syn-one-flow": "tcp(sp=40000, dp=80, seq=drnd(), syn, window=64240)",
    # New flows (random source ports): SYN cookies, closed ports.
    "syn-new-flows": "tcp(sp=drnd(), dp=80, seq=drnd(), syn, window=64240)",
    "syn-closed-port": "tcp(sp=drnd(), dp=9999, seq=drnd(), syn, window=64240)",
}

WRK_LUA = r"""cat > /tmp/report.lua <<'LUA'
done = function(summary, latency, requests)
  local errors = summary.errors.connect + summary.errors.read + summary.errors.write
    + summary.errors.status + summary.errors.timeout
  io.write(string.format('{"requests":%d,"seconds":%.3f,"errors":%d,"p50_us":%d,"p99_us":%d}\n',
    summary.requests, summary.duration / 1e6, errors, latency:percentile(50), latency:percentile(99)))
end
LUA"""


def flood_script(flood: str, mac: str) -> str:
    """trafgen on the client for 33 s, from its own address."""
    return f"""cat > /tmp/flood.cfg <<'C'
{{
  eth(da={NEXT_HOP}, sa={mac}, type=0x0800),
  ipv4(sa={ATTACKER}, da={GW}, ttl=64, df),
  {FLOODS[flood]},
}}
C
tx0=$(cat /sys/class/net/eth0/statistics/tx_packets); t0=$(date +%s.%N)
timeout 33 taskset -c 0-3 trafgen --dev eth0 --conf /tmp/flood.cfg --cpus 4 -q > /tmp/tg.log 2>&1
tx1=$(cat /sys/class/net/eth0/statistics/tx_packets); t1=$(date +%s.%N)
awk -v a=$tx0 -v b=$tx1 -v s=$t0 -v e=$t1 'BEGIN {{printf "%d\\n", (b - a) / (e - s)}}'"""


def legit_script() -> str:
    """wrk and new connections on the backend, the legitimate client."""
    return WRK_LUA + f"""
ulimit -n 1000000
sleep 2
t0=$(date +%s.%N)
taskset -c 4-7 timeout 40 wrk -t4 -c64 -d30s -s /tmp/report.lua http://{GW}/1k 2>/dev/null | grep '^{{' | tail -1 > /tmp/wrk.json
# No connection at all: a zero line, not nothing.
[ -s /tmp/wrk.json ] || echo '{{"requests":0,"seconds":30,"errors":-1,"p50_us":0,"p99_us":0}}' > /tmp/wrk.json
ok=0; total=0
for i in $(seq 20); do
  r=$(curl -s -o /dev/null -m 5 -w '%{{http_code}} %{{time_total}}' http://{GW}/1k)
  set -- $r; [ "$1" = 200 ] && ok=$((ok+1)); total=$(awk -v a=$total -v b=$2 'BEGIN {{print a+b}}')
done
t1=$(date +%s.%N)
jq -c --argjson ok $ok --argjson total $total --arg t0 $t0 --arg t1 $t1 \\
  '. + {{rps: (.requests/.seconds|floor), new_conn_ok: $ok, new_conn_avg_ms: ($total/20*1000|floor), t0: ($t0|tonumber), t1: ($t1|tonumber)}}' /tmp/wrk.json"""


SAMPLER = f"""cat > /usr/local/bin/xdp-sampler <<'S'
#!/usr/bin/env bash
# Every second: time, CPU busy and softirq %, the guard's counters, the VF's
# XDP counters, kernel SYN cookies.
prev=($(head -1 /proc/stat))
while sleep 1; do
  cur=($(head -1 /proc/stat))
  total=0; for i in 1 2 3 4 5 6 7 8; do total=$((total + cur[i] - prev[i])); done
  idle=$(( (cur[4] - prev[4]) + (cur[5] - prev[5]) )); soft=$(( cur[7] - prev[7] ))
  prev=("${{cur[@]}}")
  x=$(wafi-gateway xdp status 2>/dev/null | awk '{{printf "%s ", $2}}')
  [ -z "$x" ] && x="0 0 0 0 0 0 0 0 0 0 "
  # The Accelerated Networking VF's XDP counters, when there is a VF.
  vf=$(ip -br link | awk '$1 ~ /^enP/ {{print $1; exit}}')
  v=$( [ -n "$vf" ] && ethtool -S "$vf" | awk '$1=="rx_packets:"||$1=="rx_xdp_drop:"||$1=="rx_xdp_tx_xmit:" {{printf "%s ", $2}}')
  [ -z "$v" ] && v="0 0 0 "
  k=$(nstat -az TcpExtSyncookiesSent TcpExtListenOverflows TcpExtListenDrops TcpExtTCPReqQFullDrop 2>/dev/null | awk 'NR>1 {{printf "%s ", $2}}')
  echo "$(date +%s.%N) $(awk -v t=$total -v i=$idle 'BEGIN {{printf "%.1f", 100*(t-i)/t}}') $(awk -v t=$total -v s=$soft 'BEGIN {{printf "%.1f", 100*s/t}}') $x$v${{k:-0 0 0 0}}"
done
S
chmod +x /usr/local/bin/xdp-sampler
pkill -f xdp-sampler; nohup xdp-sampler > /var/log/xdp-sampler.log 2>&1 &
echo sampler started"""

# Columns of the sampler log after time, busy, soft.
COUNTERS = ["passed", "allowed", "denied", "syn_limited", "syn", "closed_port", "syn_cookie",
            "quic_limited", "throttled", "udp_limited", "vf_rx_packets", "vf_rx_xdp_drop", "vf_rx_xdp_tx_xmit", "kernel_syncookies",
            "listen_overflows", "listen_drops", "reqq_full_drops"]


def window(t0: float, t1: float) -> dict:
    """The gateway over [t0, t1]: average CPU, counter rates."""
    rows = []
    for line in run("proxy", f"awk '$1 >= {t0 - 1} && $1 <= {t1 + 1}' /var/log/xdp-sampler.log").splitlines():
        parts = line.split()
        if len(parts) >= 3 + len(COUNTERS):
            rows.append([float(x) for x in parts])
    if len(rows) < 3:
        return {}
    inner = [r for r in rows if t0 <= r[0] <= t1] or rows
    out = {"cpu_busy_pct": round(sum(r[1] for r in inner) / len(inner), 1),
           "cpu_softirq_pct": round(sum(r[2] for r in inner) / len(inner), 1)}
    first, last = rows[0], rows[-1]
    secs = last[0] - first[0]
    for i, name in enumerate(COUNTERS):
        out[f"{name}_per_s"] = int((last[3 + i] - first[3 + i]) / secs)
    return out


def scenario(name: str, flood: str | None, xdp: bool, mac: str, prep: str = "") -> dict:
    gw = run("proxy", ("xdp-on" if xdp else "xdp-off") + "\n" + prep)
    sent = {}
    flooder = None
    if flood:
        flooder = threading.Thread(target=lambda: sent.setdefault("pps", run("client", flood_script(flood, mac))))
        flooder.start()
    text = run("backend", legit_script())
    if flooder:
        flooder.join()
    line = next((l for l in text.splitlines() if l.startswith("{")), "{}")
    row = {"scenario": name, "flood": flood, "xdp": xdp, "setup": gw.splitlines()[-1:] or []}
    row["attack"] = json.loads(line)
    a = row["attack"]
    a["sent_pps"] = int((sent.get("pps") or "0").split()[-1] or 0) if flood else 0
    row["gateway"] = window(a["t0"], a["t1"]) if "t0" in a else {}
    g = row["gateway"]
    print(f"{name:34} xdp={'on ' if xdp else 'off'} sent={a.get('sent_pps', 0):>9}/s  "
          f"legit={a.get('rps', 0):>6} req/s p99={a.get('p99_us', 0) / 1000:.1f}ms err={a.get('errors')} "
          f"new_conn={a.get('new_conn_ok')}/20 {a.get('new_conn_avg_ms')}ms  "
          f"cpu={g.get('cpu_busy_pct')}% soft={g.get('cpu_softirq_pct')}%  "
          f"denied={g.get('denied_per_s', 0)}/s cookies={g.get('syn_cookie_per_s', 0)}/s "
          f"closed={g.get('closed_port_per_s', 0)}/s vf_xdp_drop={g.get('vf_rx_xdp_drop_per_s', 0)}/s "
          f"vf_rx={g.get('vf_rx_packets_per_s', 0)}/s kernel_cookies={g.get('kernel_syncookies_per_s', 0)}/s "
          f"listen_drops={g.get('listen_drops_per_s', 0)}/s", flush=True)
    return row


def setup() -> str:
    """The three hosts installed; the attacker's MAC."""
    binary = os.environ.get("WAFI_BIN")
    if not binary:
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "wafi-gateway"], cwd=REPO, check=True)
        target = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target"))
        binary = os.path.join(target, "release", "wafi-gateway")
    threads = [
        threading.Thread(target=lambda: print(run("backend", "bash /tmp/bench/backend.sh", ("common.sh", "backend.sh")))),
        threading.Thread(target=lambda: print(run("proxy", f"BACKEND={BACKEND} bash /tmp/bench/xdp-gateway.sh",
                                                  ("common.sh", "xdp-gateway.sh", binary)))),
    ]
    for t in threads:
        t.start()
    out = run("client", f"GW={GW} bash /tmp/bench/attack.sh", ("common.sh", "attack.sh"))
    print(out)
    for t in threads:
        t.join()
    # The legitimate client's tools, on the backend.
    print(run("backend", "apt-get install -y -qq wrk jq > /dev/null && wrk -v 2>&1 | head -1"))
    mac = next((l.split()[1] for l in out.splitlines() if l.startswith("mac ")), "")
    if not mac:
        sys.exit("attack.sh printed no MAC: the client's setup failed")
    return mac


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "xdp-results"
    smoke = os.environ.get("SMOKE") == "1"
    mac = setup()
    token = "$(cat /etc/bench/admin.token)"
    ban = f"curl -s -X PUT -H \"Authorization: Bearer {token}\" -H 'content-type: application/json' -d '{{\"secs\":3600}}' http://127.0.0.1:9101/admin/v1/security/bans/{ATTACKER} > /dev/null; sleep 3"
    unban = f"curl -s -X DELETE -H \"Authorization: Bearer {token}\" http://127.0.0.1:9101/admin/v1/security/bans/{ATTACKER} > /dev/null; sleep 3"
    print(run("proxy", SAMPLER))
    rows = []
    plan = [("baseline (no flood)", None, ""), ("banned source, UDP, one flow", "udp-one-flow", ban),
            ("banned source, SYN, one flow", "syn-one-flow", ban),
            ("SYN flood, new flows (cookies)", "syn-new-flows", unban),
            ("SYNs to a closed port, new flows", "syn-closed-port", unban)]
    if smoke:  # SMOKE=1: one flood, to prove the kit works
        plan = plan[:2]
    for name, flood, prep in plan:
        for xdp in (True, False):
            rows.append(scenario(name, flood, xdp, mac, prep))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "xdp.json"), "w") as fh:
        json.dump(rows, fh, indent=1)
    print("written", os.path.join(out, "xdp.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
