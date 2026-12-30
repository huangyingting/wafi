# DDoS runbook

This runbook is for whoever operates a WaFi gateway during a
denial-of-service attack. It says what WaFi absorbs on its own, how to tell
when an attack is beyond it, and how to escalate. The controls themselves
are described in [security/model.md](model.md); the decision not
to pay for Azure DDoS IP Protection by default is in
[decisions.md](../development/decisions.md) (2026-12-23).

```mermaid
flowchart TD
    S["Traffic rising"] --> Q1{"Is the network link full? nic_utilization_percent near 100"}
    Q1 -->|"no"| OK["XDP and the edge guard are absorbing it: watch, ban the sources"]
    Q1 -->|"yes"| Q2{"Is it HTTP?"}
    Q2 -->|"yes"| UA["Turn on the under-attack mode"]
    Q2 -->|"no, or still full"| DP["Azure DDoS IP Protection, after a cost decision"]
    UA --> Q3{"Still full?"}
    Q3 -->|"yes"| DP
    DP --> FR["A scrubbing front: Front Door or a CDN"]
```

## What the gateway handles

| Attack | Defence | Where |
| --- | --- | --- |
| Floods from known or banned sources | dropped in the network driver | XDP (`deny` lists, bans, countries, ASNs) |
| SYN floods, spoofed ones included | per-source SYN rates; SYN cookies answered in the driver | XDP |
| QUIC and UDP floods to the gateway's ports | per-source rates | XDP (`quic_per_second`, `udp_per_second`) |
| TLS handshake floods | banned sources and refused JA4 fingerprints get no handshake | before TLS |
| Application floods (HTTP) | rate limits; the reputation ladder (each client's score, raised by its blocks and failures, maps to a challenge, a rate limit, a throttle in the driver, then a ban); the under-attack mode (browsers must pass a challenge, other clients get a tight rate limit, budgets and SYN rates shrink) | edge guard |

All of these work only on traffic that reaches the VM. A flood larger than
the VM's network link (a D4s_v5 has about 12.5 Gbit/s) fills the link
before XDP sees a packet. Azure's free infrastructure protection stops the
largest floods, but not floods sized to one VM.

## Detecting a full link

```toml
# gateway.toml
[volumetric]
interface = "eth0"
capacity_mbps = 12500        # the VM size's network bandwidth
threshold = 0.8              # share of the link that counts as an attack
for_secs = 3
under_attack = true          # also turn the under-attack mode on
```

- Metrics: `wafi_gateway_nic_rx_bits_per_second`,
  `wafi_gateway_nic_rx_packets_per_second`,
  `wafi_gateway_nic_rx_dropped_per_second`,
  `wafi_gateway_nic_utilization_percent`.
- Audit: a `volumetric_suspected` event, at most every ten minutes, with
  the rates (it reaches Sentinel or Splunk with the other events).

Prometheus alert:

```yaml
- alert: WafiLinkFull
  expr: wafi_gateway_nic_utilization_percent > 80
  for: 1m
  annotations:
    summary: "{{ $labels.instance }}: the network link is {{ $value }}% full"
```

## Escalating

1. **Confirm.** The link is full (`nic_utilization_percent` near 100) and
   legitimate traffic suffers (latency, errors), not just the XDP counters
   rising. XDP dropping a flood that fits the link is the guard working.
2. **The application layer.** If the flood is HTTP, the under-attack mode
   (on already with `under_attack = true`, or
   `PUT /admin/v1/security/under_attack`) challenges browsers and tightens
   every budget; the console shows its effect.
3. **Azure DDoS IP Protection** for the gateway's public IP: adaptive
   tuning, mitigation sized to the attack, and cost protection. It costs
   about US$199 a month per public IP, plus overage; turn it on only after
   a decision on cost.

   ```bash
   az network public-ip show -g <rg> -n <gateway ip> --query ddosSettings.protectionMode
   az network public-ip update -g <rg> -n <gateway ip> --ddos-protection-mode Enabled
   az network public-ip update -g <rg> -n <gateway ip> --ddos-protection-mode Disabled   # when it is over
   ```

   For a gateway deployed by
   [spotkeeper](https://github.com/huangyingting/spotkeeper),
   `scripts/deploy.py ENV.json ddos status|enable --yes|disable` runs the
   same commands; set `"ddos_ip_protection": true` in its environment's
   gateway too, so the next `infra` run keeps it.
4. **A scrubbing front.** Azure Front Door or a CDN such as Cloudflare in
   front of the gateway absorbs floods at the edge of their networks. Then:
   - `edge.trusted_proxies` lists the front's addresses (clients are known
     from `X-Forwarded-For`);
   - `edge.require_header` checks the front's own header (Front Door:
     `X-Azure-FDID`);
   - the gateway's NSG lets only the front in.
5. **Afterwards.** Turn paid protection off if it was only for the
   incident. The audit log and the reputation scores show who attacked:
   ban their networks, or share them with other WaFi deployments (the
   threat-intelligence list at `/.wafi/intel`, `[intel]` in the security
   policy).

## Testing the path

The detection can be tried without an attack: `[volumetric]` with a small
`capacity_mbps` (say 10) on a test gateway, and a download or `iperf3`
through it. `scripts/test/xdp.sh` exercises the driver-level defences in a
network namespace.
