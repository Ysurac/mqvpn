#!/usr/bin/env python3
# mqvpn hybrid TCP lane — one grouped-bar PNG+SVG per scheduler from a
# hybrid_mode CSV written by bench_hybrid_scheduler.sh: single-path, hybrid
# OFF and hybrid ON side by side for each iperf3 -P, in the style of the
# bandwidth aggregation chart (bench_plot.py).
#
# Usage: plot_hybrid_scheduler_csv.py <csv> <cap_mbps> <link_label> <version> [tag]
#   e.g. plot_hybrid_scheduler_csv.py hybrid_mode_1785306660.csv 380 \
#          "300 Mbit / 10 ms + 80 Mbit / 30 ms" v0.23.0 asym
# Invalid reps (VPN_FAIL / ZERO_BW / NO_LANE / NOT_SINGLE) are excluded,
# matching the bench script's own summary; 1PATH / NO_PATHDATA reps carry a
# valid number and count. An arm the CSV does not have is left out, and a cell
# with no valid rep gets no bar.
import csv as csvmod
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

if len(sys.argv) < 5:
    sys.exit("Usage: plot_hybrid_scheduler_csv.py <csv> <cap_mbps> <link_label> <version> [tag]")
CSV, CAP, LINK_LABEL, VERSION = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]
TAG = sys.argv[5] if len(sys.argv) > 5 else "csv"
OUT = os.path.dirname(os.path.abspath(CSV))
STAMP = os.path.basename(CSV).rsplit("_", 1)[-1].removesuffix(".csv")

with open(CSV) as f:
    rows = [r for r in csvmod.DictReader(f)
            if r["status"] in ("OK", "1PATH", "NO_PATHDATA") and r["bw_mbps"]]
if not rows:
    sys.exit(f"{CSV}: no valid rows")
scheds = sorted({r["scheduler"] for r in rows})
P = sorted({int(r["P"]) for r in rows})
x = np.arange(len(P))

# (csv value, legend label, colour) — colours as in bench_plot.py
ARMS = (("single", "Single-path", "#666666"),
        ("off", "Multipath, hybrid OFF (raw)", "#e67300"),
        ("on", "Multipath, hybrid ON (TCP lane)", "#0077cc"))


def make(sched):
    srows = [r for r in rows if r["scheduler"] == sched]
    arms = [a for a in ARMS if any(r["hybrid"] == a[0] for r in srows)]
    w = 0.8 / len(arms)
    fig, ax = plt.subplots(figsize=(10, 6), facecolor="white")
    for i, (key, label, color) in enumerate(arms):
        xs, mean, lo, hi = [], [], [], []
        for j, p in enumerate(P):
            v = [float(r["bw_mbps"]) for r in srows
                 if r["hybrid"] == key and int(r["P"]) == p]
            if v:
                xs.append(x[j] + (i - (len(arms) - 1) / 2) * w)
                mean.append(np.mean(v)); lo.append(min(v)); hi.append(max(v))
        mean, lo, hi = map(np.array, (mean, lo, hi))
        bars = ax.bar(xs, mean, w, label=label, color=color, alpha=0.85, zorder=3,
                      yerr=np.clip(np.vstack([mean - lo, hi - mean]), 0, None),
                      error_kw=dict(ecolor="#222", elinewidth=1.0, capsize=3, zorder=4))
        ax.bar_label(bars, labels=[f"{m:.0f}" for m in mean], padding=3, fontsize=8)

    ax.axhline(CAP, color="#cc0000", ls="--", lw=1.5, alpha=0.7,
               label=f"Theoretical max ({CAP:.0f} Mbps)")
    ax.set_xticks(x); ax.set_xticklabels(P)
    ax.set_xlabel("iperf3 Parallel TCP Streams (-P)", fontsize=12)
    ax.set_ylabel("Throughput (Mbps)", fontsize=12)
    ax.set_ylim(0, CAP * 1.12)
    ax.set_title(f"Hybrid TCP lane — {sched}, {LINK_LABEL} (mqvpn {VERSION}, netns)", fontsize=13)
    ax.legend(loc="lower right", fontsize=9, framealpha=0.9)
    ax.grid(axis="y", alpha=0.3, zorder=0)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"hybrid_mode_{TAG}_{sched}_{STAMP}.{ext}"),
                    dpi=150, facecolor="white")
    plt.close(fig)


for s in scheds:
    make(s)
print("wrote:", ", ".join(f"hybrid_mode_{TAG}_{s}_{STAMP}.{{png,svg}}" for s in scheds))
