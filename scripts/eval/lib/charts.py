#!/usr/bin/env python3
"""Charts of an evaluation against an earlier one (docs/benchmarks/charts/<run>/*.png).

    charts.py --old <run dir> --new <run dir> --out <dir>
              [--ab <A/B dir>] [--flame-old <dir>] [--flame-new <dir>]
              [--zstd-before <bench txt>] [--zstd-after <bench txt>]

Run dirs are scripts/eval/parallel.sh outputs (scorecard.md and the
*.jsonl files); --ab holds <before|after>-<round>/resume.jsonl; the flame
dirs are scripts/perf/proxies/profile.sh outputs (<workload>/by-crate.txt,
stat.txt and <workload>.load.json); the zstd files are
tools/compare/benches/zstd.rs outputs. Needs matplotlib.

Style (the repository's chart conventions): one question a chart, answered
in its title; WaFi in the accent blue, the others recessive; thin rounded
marks, hairline grid, direct labels on the marks that matter; text in ink
tokens, never in series colours.
"""

import argparse
import json
import os
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

# Palette (validated: scripts in the dataviz guidance; light surface).
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"
BLUE = "#2a78d6"  # WaFi now
BLUE_LIGHT = "#86b6ef"  # WaFi before (same hue, lighter step)
ORANGE = "#eb6834"
AQUA = "#1baf7a"
RED = "#e34948"
GRAY = "#c9c7bf"  # other engines (de-emphasis)
GRAY_DARK = "#8f8d86"
NEUTRAL = "#e4e2db"

plt.rcParams.update(
    {
        "font.family": ["Noto Sans CJK SC", "Liberation Sans", "DejaVu Sans"],
        "font.size": 10.5,
        "axes.edgecolor": AXIS,
        "axes.labelcolor": INK2,
        "axes.titlesize": 15,
        "xtick.color": MUTED,
        "ytick.color": INK2,
        "xtick.major.size": 0,
        "ytick.major.size": 0,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "svg.fonttype": "none",
    }
)


# ---------------------------------------------------------------- helpers


def figure(w=10, h=5.6):
    fig, ax = plt.subplots(figsize=(w, h), dpi=200)
    return fig, ax


def headline(fig, title, subtitle, source):
    fig.text(0.035, 0.955, title, fontsize=16.5, fontweight="bold", color=INK, va="top")
    fig.text(0.035, 0.885, subtitle, fontsize=10.5, color=INK2, va="top")
    fig.text(0.035, 0.025, source, fontsize=8.5, color=MUTED, va="bottom")


def clean(ax, grid_axis="x"):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def hbar(ax, y, x0, width, height, color, round_end=True, radius=None):
    """A horizontal bar from x0 to x0+width, separated from its neighbours
    by a 2px surface gap (round_end and radius are kept for callers)."""
    if width <= 0:
        return
    ax.barh(y, width, left=x0, height=height, color=color, edgecolor=SURFACE, linewidth=1.6)


def save(fig, out, name):
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / f"{name}.png", dpi=200)
    plt.close(fig)
    print(out / f"{name}.png")


def rows(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path):
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def tally(scorecard):
    """{axis: (leads, ties, trails)} from a scorecard's summary table."""
    out = {}
    for line in open(scorecard):
        m = re.match(r"\| (\d)\. ([^|]+?) \| (\d+) \| (\d+) \| (\d+) \|", line)
        if m:
            out[m.group(2).strip()] = tuple(int(m.group(i)) for i in (3, 4, 5))
    return out


# ---------------------------------------------------------------- charts


def chart_tally(old, new, out):
    a, b = tally(old / "scorecard.md"), tally(new / "scorecard.md")
    axes = [k for k in b if k in a and sum(b[k]) and k != "LLM gateway"]
    fig, ax = figure(10, 5.8)
    fig.subplots_adjust(left=0.25, right=0.96, top=0.74, bottom=0.14)
    clean(ax, "x")
    y = 0
    ticks, labels = [], []
    h = 0.32
    for axis in axes:
        for run, data, tag in (("12-28", a, "before"), ("12-29", b, "now")):
            lead, tie, trail = data[axis]
            total = lead + tie + trail
            lp, tp, rp = (100 * v / total for v in (lead, tie, trail))
            # Diverging: trails to the left of 0, ties centred on 0, leads right.
            hbar(ax, y, -tp / 2 - rp, rp, h, RED, round_end=False, radius=0.6)
            hbar(ax, y, -tp / 2, tp, h, NEUTRAL, round_end=False, radius=0)
            hbar(ax, y, tp / 2, lp, h, BLUE if tag == "now" else BLUE_LIGHT, round_end=False, radius=0.6)
            for v, x, dark in ((trail, -tp / 2 - rp / 2, True), (tie, 0, False), (lead, tp / 2 + lp / 2, True)):
                if v and (v / total) > 0.06:
                    color = "#ffffff" if dark and not (dark and tag == "before" and x > 0) else INK
                    ax.text(x, y, str(v), ha="center", va="center", fontsize=8.5, color=color, fontweight="bold")
            ax.text(-104, y, run, ha="right", va="center", fontsize=8.5, color=MUTED)
            y -= 0.4
        ticks.append(y + 0.6)
        labels.append(axis)
        y -= 0.45
    ax.set_xlim(-100, 100)
    ax.set_ylim(y + 0.2, 0.45)
    ax.set_yticks(ticks, labels, fontsize=10.5, color=INK)
    ax.tick_params(axis="y", pad=46)
    ax.set_xticks([-100, -50, 0, 50, 100], ["100%", "50%", "0", "50%", "100%"])
    ax.axvline(0, color=AXIS, linewidth=1)
    fig.text(0.25, 0.775, "◀ WaFi trails", color=INK2, fontsize=9)
    fig.text(0.96, 0.775, "WaFi leads ▶", color=INK2, fontsize=9, ha="right")
    fig.text(0.605, 0.775, "ties (within 5%) centred", color=MUTED, fontsize=9, ha="center")
    headline(
        fig,
        "Trailing rows fell from 25 to 13 between the two runs",
        "Share of scorecard rows where WaFi leads, ties or trails nginx, HAProxy, Envoy and Caddy; "
        "count on each segment",
        "Evaluations of 2026-12-28 (b432894) and 2026-12-29 (53cf06c), 25 and 28 scenarios, "
        "4 rigs each (Xeon 8370C, D4s_v5 proxy). scripts/eval/lib/report.py",
    )
    save(fig, out, "01-scorecard")


def chart_tls_memory(old, new, out):
    def at(run, n):
        return {r["engine"]: r["kib_per_conn"] for r in rows(run / "conns.jsonl") if r.get("n") == n}

    o, n = at(old, 50000), at(new, 50000)
    items = [
        ("WaFi now", n["wafi"], BLUE),
        ("nginx", n["nginx"], GRAY),
        ("HAProxy", n["haproxy"], GRAY),
        ("WaFi 12-28", o["wafi"], BLUE_LIGHT),
        ("Envoy", n["envoy"], GRAY),
        ("Caddy", n["caddy"], GRAY),
    ]
    items.sort(key=lambda t: t[1])
    fig, ax = figure(10, 5.2)
    fig.subplots_adjust(left=0.16, right=0.94, top=0.76, bottom=0.14)
    clean(ax, "x")
    for i, (name, v, c) in enumerate(items):
        y = len(items) - 1 - i
        hbar(ax, y, 0, v, 0.56, c, radius=0.6)
        ax.text(v + 0.8, y, f"{v:.1f} KiB", va="center", fontsize=10,
                color=INK if c == BLUE else INK2, fontweight="bold" if c == BLUE else "normal")
    ax.set_yticks(range(len(items)), [t[0] for t in reversed(items)], fontsize=10.5, color=INK)
    ax.set_xlim(0, max(v for _, v, _ in items) * 1.15)
    ax.set_ylim(-0.6, len(items) - 0.4)
    ax.set_xlabel("KiB of memory per idle TLS connection (50,000 held open)", color=INK2)
    ax.annotate(
        "−51%: rustls's 4 KiB receive buffer\nnow given back while idle (#120)",
        xy=(n["wafi"] + 7.2, len(items) - 1), xytext=(n["wafi"] + 12, len(items) - 1.12),
        fontsize=9.5, color=INK2,
    )
    headline(
        fig,
        "An idle TLS connection now costs WaFi half of what nginx needs",
        "P5: 50,000 keep-alive TLS connections held idle; memory of the proxy process over the "
        "connections",
        "Evaluation of 2026-12-29 (53cf06c) against 2026-12-28 (b432894); "
        "scripts/eval/perf/conns.sh, D4s_v5 proxy",
    )
    save(fig, out, "02-idle-tls-memory")


def chart_handshake_ab(new, ab, out):
    full = {(r["clients"]): r for r in rows(new / "resume.jsonl") if r.get("engine") == "wafi"}
    nginx = {(r["clients"]): r for r in rows(new / "resume.jsonl") if r.get("engine") == "nginx"}
    series = {"before": [], "after": []}
    for d in sorted(Path(ab).glob("*-*")):
        label = d.name.split("-")[0]
        for r in rows(d / "resume.jsonl"):
            series[label].append(r)
    cats = [(64, "cpu_us_full", "64 clients · full handshake"),
            (64, "cpu_us_resumed", "64 clients · resumed"),
            (512, "cpu_us_full", "512 clients · full handshake"),
            (512, "cpu_us_resumed", "512 clients · resumed")]
    fig, ax = figure(10, 5.4)
    fig.subplots_adjust(left=0.25, right=0.95, top=0.74, bottom=0.17)
    clean(ax, "x")
    for i, (c, key, name) in enumerate(cats):
        y = len(cats) - 1 - i
        ax.axhline(y, color=GRID, linewidth=0.8, zorder=0)
        for label, color, dy in (("before", ORANGE, 0.12), ("after", BLUE, -0.12)):
            for r in series[label]:
                if r["clients"] == c:
                    ax.scatter(r[key], y + dy, s=70, color=color, edgecolor=SURFACE, linewidth=2, zorder=3)
        v = full[c][key]
        ax.scatter(v, y, s=90, facecolor="none", edgecolor=GRAY_DARK, linewidth=1.6, zorder=3)
        ax.scatter(nginx[c][key], y, s=90, marker="|", color=GRAY_DARK, linewidth=2, zorder=3)
        if c == 64 and key == "cpu_us_full":
            ax.annotate("single full-run reading:\nnot reproduced", xy=(v, y), xytext=(v + 20, y + 0.55),
                        fontsize=9, color=INK2, arrowprops=dict(arrowstyle="-", color=AXIS, lw=1))
    ax.set_yticks(range(len(cats)), [c[2] for c in reversed(cats)], fontsize=10.5, color=INK)
    ax.set_xlim(300, 760)
    ax.set_ylim(-0.6, len(cats) - 0.2)
    ax.set_xlabel("proxy CPU (µs) per new TLS 1.3 connection", color=INK2)
    handles = [
        plt.Line2D([], [], marker="o", ls="", color=ORANGE, markersize=8, label="before the TLS change (829ce97), 2 rounds"),
        plt.Line2D([], [], marker="o", ls="", color=BLUE, markersize=8, label="after (53cf06c), 2 rounds"),
        plt.Line2D([], [], marker="o", ls="", markerfacecolor="none", markeredgecolor=GRAY_DARK, markersize=9, label="full evaluation run"),
        plt.Line2D([], [], marker="|", ls="", color=GRAY_DARK, markersize=11, markeredgewidth=2, label="nginx (same run)"),
    ]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.25, 0.85), ncol=4, frameon=False,
               fontsize=8.5, labelcolor=INK2, handletextpad=0.3, columnspacing=1.2)
    headline(
        fig,
        "The TLS rewrite did not make handshakes more expensive",
        "P4 connection churn: the 595 µs in the full run did not reproduce when the two builds "
        "alternated on one rig",
        "A/B on rig 5 (D4s_v5), 2026-12-29; scripts/eval/perf/resume.sh",
    )
    save(fig, out, "03-handshake-ab")


# Instructions per WAF transaction (callgrind, portable path, gateway preset;
# docs/performance/component-results.md "The WAF engine"), origin/main -> #134's tip.
WAF_INSTR = [
    ("GET with a query", 617632, 542122),
    ("1.8 KB JSON POST", 2415949, 1971802),
    ("form POST", 548686, 471929),
    ("blocked SQL injection", 482857, 446961),
    ("2 KB JSON (head-to-head)", 1727148, 1409426),
    ("multipart (head-to-head)", 640894, 573976),
    ("XSS (head-to-head)", 594899, 533455),
    ("JSON (head-to-head)", 481507, 418857),
]


def chart_waf_dumbbell(out):
    data = sorted(WAF_INSTR, key=lambda t: (t[2] - t[1]) / t[1])
    fig, ax = figure(10, 5.6)
    fig.subplots_adjust(left=0.24, right=0.9, top=0.76, bottom=0.14)
    clean(ax, "x")
    for i, (name, before, after) in enumerate(data):
        y = len(data) - 1 - i
        b, a = before / 1000, after / 1000
        ax.plot([a, b], [y, y], color=BLUE_LIGHT, linewidth=3, solid_capstyle="round", zorder=1)
        ax.scatter(b, y, s=70, color=GRAY_DARK, edgecolor=SURFACE, linewidth=2, zorder=3)
        ax.scatter(a, y, s=80, color=BLUE, edgecolor=SURFACE, linewidth=2, zorder=3)
        pct = (after - before) / before * 100
        ax.text(b + 40, y, f"{pct:.1f}%".replace("-", "−"), va="center", fontsize=10, color=INK, fontweight="bold")
    ax.set_yticks(range(len(data)), [d[0] for d in reversed(data)], fontsize=10.5, color=INK)
    ax.set_xlabel("thousand instructions per WAF transaction (callgrind, portable path)", color=INK2)
    ax.set_xlim(300, 2700)
    ax.set_ylim(-0.6, len(data) - 0.4)
    handles = [
        plt.Line2D([], [], marker="o", ls="", color=GRAY_DARK, markersize=8, label="before #134"),
        plt.Line2D([], [], marker="o", ls="", color=BLUE, markersize=8, label="after (on security/review)"),
    ]
    fig.legend(handles=handles, loc="upper right", bbox_to_anchor=(0.9, 0.86), ncol=2, frameon=False,
               fontsize=9.5, labelcolor=INK2)
    headline(
        fig,
        "The WAF does 7–18% less work per request",
        "OWASP CRS 4.32 PL1 as the gateway runs a site; one literal search per value, shared "
        "cache entries, fewer allocations",
        "Issue #134 (worker V), 6 commits; identical verdicts: CRS corpus 5463/5463, "
        "ModSecurity suites with no new failures",
    )
    save(fig, out, "04-waf-instructions")


def zstd_ratios(path):
    t = {}
    unit = {"ns": 1e-3, "µs": 1, "ms": 1e3, "s": 1e6}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"zstd::decode/(\w+)/(\d+)/l(\d+)/(ours|zstd)\s+([\d.]+) (ns|µs|ms|s) ", line)
        if m:
            k, n, lvl, who, v, u = m.groups()
            t[(k, int(n), int(lvl), who)] = float(v) * unit[u]
    sizes = [1024, 16384, 131072, 1048576, 4194304]
    kinds = ["json", "logs", "noise"]
    grid = []
    for k in kinds:
        row = []
        for n in sizes:
            r = [t[(k, n, lvl, "ours")] / t[(k, n, lvl, "zstd")] for lvl in (3, 19) if (k, n, lvl, "ours") in t]
            row.append(sum(r) / len(r) if r else float("nan"))
        grid.append(row)
    return kinds, sizes, grid


def chart_zstd(before, after, out):
    kinds, sizes, g0 = zstd_ratios(before)
    _, _, g1 = zstd_ratios(after)
    cmap = LinearSegmentedColormap.from_list("div", ["#1c5cab", "#86b6ef", "#f0efec", "#f2a39f", "#c63a39"])
    norm = matplotlib.colors.TwoSlopeNorm(vmin=0.6, vcenter=1.0, vmax=2.2)
    fig, axs = plt.subplots(1, 2, figsize=(11, 4.6), dpi=200)
    fig.subplots_adjust(left=0.13, right=0.98, top=0.7, bottom=0.17, wspace=0.08)
    labels = ["1 KiB", "16 KiB", "128 KiB", "1 MiB", "4 MiB"]
    for ax, g, title in ((axs[0], g0, "our decoder (as merged)"), (axs[1], g1, "with worker Z's changes (not landed)")):
        ax.imshow(g, cmap=cmap, norm=norm, aspect="auto")
        for i in range(len(kinds)):
            for j in range(len(sizes)):
                v = g[i][j]
                ax.text(j, i, f"{v:.2f}×", ha="center", va="center", fontsize=10.5,
                        color="#ffffff" if v < 0.75 or v > 1.75 else INK, fontweight="bold")
        ax.set_xticks(range(len(sizes)), labels)
        ax.set_yticks(range(len(kinds)), ["JSON", "logs", "Huffman-heavy"] if ax is axs[0] else [])
        ax.set_title(title, fontsize=10.5, color=INK2, loc="left", pad=8)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.set_xticks([x - 0.5 for x in range(1, len(sizes))], minor=True)
        ax.set_yticks([y - 0.5 for y in range(1, len(kinds))], minor=True)
        ax.grid(which="minor", color=SURFACE, linewidth=3)
        ax.tick_params(which="minor", length=0)
    headline(
        fig,
        "Our zstd decoder beats libzstd on Huffman-heavy bodies, not yet on text",
        "Decode time divided by libzstd 1.5.7's (mean of levels 3 and 19); blue: ours faster, "
        "red: slower",
        "tools/compare/benches/zstd.rs on the build VM (D48ds_v5), the gateway's path (8 KiB reads, 8 MiB "
        "window cap); issue #137",
    )
    save(fig, out, "05-zstd-vs-libzstd")


def chart_scale(new, out):
    data = {}
    for r in rows(new / "scale.jsonl"):
        data.setdefault(r["engine"], {})[r["cores"]] = r["rps"]
    names = {"wafi": "WaFi", "nginx": "nginx", "haproxy": "HAProxy", "envoy": "Envoy", "caddy": "Caddy"}
    xs = [1, 2, 4]
    fig, ax = figure(10, 5.6)
    fig.subplots_adjust(left=0.1, right=0.84, top=0.76, bottom=0.14)
    clean(ax, "y")
    ax.spines["bottom"].set_visible(False)
    for e in ("caddy", "envoy", "haproxy", "nginx", "wafi"):
        ys = [data[e][x] / 1000 for x in xs]
        color = BLUE if e == "wafi" else (GRAY_DARK if e == "nginx" else GRAY)
        lw = 2.6 if e == "wafi" else 2
        ax.plot(range(3), ys, color=color, linewidth=lw, solid_capstyle="round", zorder=3 if e == "wafi" else 2)
        ax.scatter(range(3), ys, s=60 if e == "wafi" else 40, color=color, edgecolor=SURFACE, linewidth=2,
                   zorder=4)
        dy = {"wafi": 3.5, "nginx": -1.5, "haproxy": -5.5}.get(e, 0)
        ax.text(2.08, ys[-1] + dy, f"{names[e]}  {ys[-1]:.0f}k", va="center", fontsize=10,
                color=INK if e == "wafi" else INK2, fontweight="bold" if e == "wafi" else "normal")
    ax.set_xticks(range(3), ["1 core", "2 cores", "4 vCPUs\n(2 cores, hyperthreaded)"])
    ax.set_ylabel("thousand requests per second", color=INK2)
    ax.set_xlim(-0.15, 2.05)
    ax.set_ylim(0, 115)
    ax.annotate("+15% over nginx on one core", xy=(0.02, data["wafi"][1] / 1000 + 1.5), xytext=(0.1, 88),
                fontsize=9.5, color=INK2, arrowprops=dict(arrowstyle="-", color=AXIS, lw=1))
    headline(
        fig,
        "WaFi leads at every core count",
        "P6: saturated HTTP/1.1 GET /1k over TLS, the proxy limited to 1 core, 2 cores, then every vCPU",
        "Evaluation of 2026-12-29 (53cf06c), one rig for every engine (rig 3, D4s_v5); "
        "scripts/eval/perf/scale.sh",
    )
    save(fig, out, "06-scale-up")


def chart_slo_ratio(old, new, out):
    def ratio(run, name):
        cpu = {}
        for r in rows(run / name):
            if "cpu_us_per_req" in r and r.get("engine") in ("wafi", "nginx") and r.get("ok"):
                cpu.setdefault(r["rate"], {})[r["engine"]] = r["cpu_us_per_req"]
        pts = sorted((rate, v["wafi"] / v["nginx"]) for rate, v in cpu.items() if len(v) == 2)
        return pts

    fig, ax = figure(10, 5.4)
    fig.subplots_adjust(left=0.1, right=0.86, top=0.76, bottom=0.15)
    clean(ax, "y")
    for run, color, label, dy in ((old, BLUE_LIGHT, "12-28", 0.014), (new, BLUE, "12-29", -0.014)):
        pts = [(r, v) for r, v in ratio(run, "slo.jsonl") if r >= 5000]
        xs = [p[0] / 1000 for p in pts]
        ys = [p[1] for p in pts]
        ax.plot(xs, ys, color=color, linewidth=2.2, solid_capstyle="round")
        ax.scatter(xs, ys, s=36, color=color, edgecolor=SURFACE, linewidth=1.5, zorder=3)
        ax.text(xs[-1] + 1.2, ys[-1] + dy, label, va="center", fontsize=10, color=INK)
    ax.axhline(1, color=GRAY_DARK, linewidth=1)
    ax.text(5, 1.012, "nginx = 1.0", fontsize=9, color=MUTED)
    ax.set_ylim(0.75, 1.15)
    ax.set_xlabel("offered rate (thousand requests/s, production mix, HTTP/1.1)", color=INK2)
    ax.set_ylabel("WaFi CPU per request ÷ nginx's", color=INK2)
    headline(
        fig,
        "Near capacity WaFi needs about 5% less CPU per request than nginx, in both runs",
        "P1 production mix: WaFi's proxy CPU per request ÷ nginx's at each offered rate (same rig within a run); "
        "the lower SLO step on 12-29 was the rig",
        "Evaluations of 2026-12-28 and 2026-12-29; scripts/eval/perf/slo.sh",
    )
    save(fig, out, "07-slo-cpu-vs-nginx")


GROUPS = [
    ("kernel", lambda c: c == "kernel"),
    ("WAF engine (wafi_modsec, wafi_inspect)", lambda c: c in ("wafi_modsec", "wafi_inspect")),
    ("HTTP (wafi_http, http)", lambda c: c in ("wafi_http", "wafi_http_types", "http", "hyper", "h2")),
    ("TLS & crypto (rustls, aws-lc)", lambda c: c.startswith("rustls") or "aws" in c or "curve25519" in c.lower()),
    ("allocation (mimalloc)", lambda c: c == "mimalloc"),
    ("gateway (wafi_core, wafi_common, wafi_runtime)", lambda c: c in ("wafi_core", "wafi_common", "wafi_runtime")),
]


def crate_shares(d):
    shares = {}
    for line in open(d / "by-crate.txt"):
        m = re.match(r"\s*([\d.]+)%\s+(.+)", line)
        if m:
            shares[m.group(2).strip()] = float(m.group(1))
    out = {}
    for name, test in GROUPS:
        out[name] = sum(v for c, v in shares.items() if test(c))
    out["other"] = max(0.0, 100 - sum(out.values()))
    return out


def cpu_per_req(d, load):
    task = None
    for line in open(d / "stat.txt"):
        m = re.match(r"\s*([\d.,]+) msec task-clock", line)
        if m:
            task = float(m.group(1).replace(",", ""))
    secs = 8.0
    rps = json.load(open(load))["rps"] if os.path.exists(load) else None
    return task * 1000 / (rps * secs) if task and rps else None


def chart_flame(flame_old, flame_new, out):
    workloads = ["h1-1k", "h2-1k", "tls-1k", "waf-get", "waf-json", "waf-json_2k", "waf-form", "waf-sqli"]
    workloads = [w for w in workloads if (flame_old / w).is_dir() and (flame_new / w).is_dir()]
    names = {"h1-1k": "HTTP/1.1 1 KiB", "h2-1k": "HTTP/2 1 KiB", "tls-1k": "new TLS conn.",
             "waf-get": "WAF: GET", "waf-json": "WAF: JSON", "waf-json_2k": "WAF: 2 KB JSON",
             "waf-form": "WAF: form", "waf-sqli": "WAF: SQLi (blocked)"}
    colors = {GROUPS[0][0]: "#d6d4cc", GROUPS[1][0]: BLUE, GROUPS[2][0]: AQUA, GROUPS[3][0]: ORANGE,
              GROUPS[4][0]: "#e87ba4", GROUPS[5][0]: "#6250d6", "other": "#ecebe6"}
    order = [g[0] for g in GROUPS] + ["other"]
    fig, ax = figure(11, 6.4)
    fig.subplots_adjust(left=0.17, right=0.97, top=0.74, bottom=0.23)
    clean(ax, "x")
    y = 0
    ticks, labels = [], []
    h = 0.34
    for w in workloads:
        for tag, base, alpha in (("12-28", flame_old, 0.55), ("now", flame_new, 1.0)):
            s = crate_shares(base / w)
            x = 0
            for g in order:
                v = s[g]
                if v > 0:
                    ax.barh(y, v - 0.3 if v > 0.6 else v, left=x, height=h, color=colors[g], alpha=alpha,
                            linewidth=0)
                    if v >= 7:
                        ax.text(x + v / 2, y, f"{v:.0f}", ha="center", va="center", fontsize=8,
                                color="#ffffff" if g in (GROUPS[1][0], GROUPS[5][0]) else INK)
                x += v
            ax.text(101.5, y, tag, va="center", fontsize=8.5, color=INK if tag == "now" else MUTED)
            y -= 0.38
        ticks.append(y + 0.57)
        labels.append(names.get(w, w))
        y -= 0.3
    ax.set_yticks(ticks, labels, fontsize=10, color=INK)
    ax.set_xlim(0, 100)
    ax.set_ylim(y + 0.1, 0.4)
    ax.set_xticks([0, 25, 50, 75, 100], ["0", "25%", "50%", "75%", "100%"])
    handles = [plt.Rectangle((0, 0), 1, 1, color=colors[g]) for g in order]
    fig.legend(handles, order, loc="lower left", bbox_to_anchor=(0.17, 0.06), ncol=4, frameon=False,
               fontsize=8.5, labelcolor=INK2)
    fig.subplots_adjust(right=0.86)
    headline(
        fig,
        "Where the gateway's CPU goes, 12-28 against now",
        "Share of perf samples by crate group, proxy saturated; faded: 12-28 (b432894), solid: today. "
        "Shares only: rates under the profiler differ by rig (see the A/B chart)",
        "scripts/perf/proxies/profile.sh on a D4s_v5 rig (perf -F 1999, DWARF call graphs); "
        "flame graphs in docs/performance/flamegraphs/",
    )
    save(fig, out, "08-cpu-by-crate")


def chart_plain_ab(ab, out):
    data = {}
    for f in sorted(Path(ab).glob("*.jsonl")):
        label = f.stem.split("-")[0]
        for r in rows(f):
            engine = r.get("label") or r.get("proxy") or r.get("engine")
            data.setdefault((engine, r.get("kind"), r.get("what")), {}).setdefault(label, []).append(r["rps"])
    cats = [("h1", "/16k", "HTTP/1.1 16 KiB"), ("h1", "/1k", "HTTP/1.1 1 KiB"), ("h2", "/1k", "HTTP/2 1 KiB"),
            ("tls", "/1k", "new TLS connection a request")]
    fig, ax = figure(10, 5.0)
    fig.subplots_adjust(left=0.27, right=0.95, top=0.72, bottom=0.17)
    clean(ax, "x")
    for i, (kind, what, name) in enumerate(cats):
        y = len(cats) - 1 - i
        ax.axhline(y, color=GRID, linewidth=0.8, zorder=0)
        for label, color, dy in (("before", ORANGE, 0.12), ("after", BLUE, -0.12)):
            for v in data.get(("wafi", kind, what), {}).get(label, []):
                ax.scatter(v / 1000, y + dy, s=70, color=color, edgecolor=SURFACE, linewidth=2, zorder=3)
        for runs in data.get(("nginx", kind, what), {}).values():
            for v in runs:
                ax.scatter(v / 1000, y, s=90, marker="|", color=GRAY_DARK, linewidth=2, zorder=3)
    ax.set_xscale("log")
    ax.set_xticks([5, 10, 20, 50, 100], ["5k", "10k", "20k", "50k", "100k"])
    ax.set_yticks(range(len(cats)), [c[2] for c in reversed(cats)], fontsize=10.5, color=INK)
    ax.set_ylim(-0.6, len(cats) - 0.4)
    ax.set_xlabel("requests per second (log scale)", color=INK2)
    handles = [
        plt.Line2D([], [], marker="o", ls="", color=ORANGE, markersize=8, label="before the TLS change (829ce97)"),
        plt.Line2D([], [], marker="o", ls="", color=BLUE, markersize=8, label="after (53cf06c)"),
        plt.Line2D([], [], marker="|", ls="", color=GRAY_DARK, markersize=11, markeredgewidth=2, label="nginx, same rig"),
    ]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.27, 0.84), ncol=3, frameon=False,
               fontsize=9, labelcolor=INK2)
    headline(
        fig,
        "Halving idle TLS memory cost no throughput",
        "Saturated plain proxying, the two builds alternated on one rig, two rounds each",
        "A/B on rig 4 (D4s_v5), 2026-12-29; scripts/perf/proxies/run.sh plain",
    )
    save(fig, out, "09-plain-ab")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--old", type=Path, required=True)
    p.add_argument("--new", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--ab", type=Path)
    p.add_argument("--ab-plain", type=Path)
    p.add_argument("--flame-old", type=Path)
    p.add_argument("--flame-new", type=Path)
    p.add_argument("--zstd-before", type=Path)
    p.add_argument("--zstd-after", type=Path)
    a = p.parse_args()
    chart_tally(a.old, a.new, a.out)
    chart_tls_memory(a.old, a.new, a.out)
    if a.ab:
        chart_handshake_ab(a.new, a.ab, a.out)
    chart_waf_dumbbell(a.out)
    if a.zstd_before and a.zstd_after:
        chart_zstd(a.zstd_before, a.zstd_after, a.out)
    chart_scale(a.new, a.out)
    chart_slo_ratio(a.old, a.new, a.out)
    if a.ab_plain:
        chart_plain_ab(a.ab_plain, a.out)
    if a.flame_old and a.flame_new and a.flame_new.is_dir():
        chart_flame(a.flame_old, a.flame_new, a.out)


if __name__ == "__main__":
    main()
