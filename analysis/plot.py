#!/usr/bin/env python3
"""Draw figures/threshold.png from results/results.json. Needs matplotlib."""
import json, pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = pathlib.Path(__file__).resolve().parent.parent
res = json.loads((ROOT / "results/results.json").read_text())["by_threshold"]
SERIES = [("deepseek-v4-flash@baseten", "older version (v4)", "#2a78d6"),
          ("deepseek-v4.1-flash@baseten", "newer version (v4.1)", "#eb6834")]
INK, MUTED, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
fig, ax = plt.subplots(figsize=(7.6, 4.3), dpi=200, facecolor=SURFACE)
ax.set_facecolor(SURFACE)
x = [int(t) for t in res[SERIES[0][0]]]
ax.axvspan(88.2, 91.8, color="#efeeea", zorder=0, lw=0)
ax.text(90, 98, "threshold fixed\nbefore the run", ha="center", va="top", color=MUTED, fontsize=8.5)
for key, name, color in SERIES:
    y = [res[key][str(t)] for t in x]
    ax.plot(x, y, color=color, lw=2, marker="o", ms=8, mec=SURFACE, mew=2, label=name, zorder=3, clip_on=False)
    for t, dy in ((85, 10), (90, 10)):
        v = res[key][str(t)]
        ax.annotate(str(v), (t, v), xytext=(0, 10 if v == 4 else dy if key == SERIES[0][0] else -17),
                    textcoords="offset points", ha="center", color=INK, fontsize=10, fontweight="bold")
    ax.annotate(name, (95, y[-1]), xytext=(11, 0), textcoords="offset points", va="center", color=INK, fontsize=9.5)
ax.set(xlim=(69, 95.5), ylim=(0, 104), xticks=x, yticks=[0, 25, 50, 75, 100])
ax.set_xlabel("confidence needed to auto-close an alert", color=MUTED)
ax.set_ylabel("auto-closed events (of 104)", color=MUTED)
ax.grid(axis="y", color=GRID, lw=0.8)
ax.tick_params(length=0, colors=MUTED)
for s in ax.spines.values():
    s.set_visible(False)
fig.suptitle("One auto-close rule, two versions of the same model", x=0.02, y=0.975, ha="left",
             color=INK, fontsize=12.5, fontweight="bold")
fig.text(0.02, 0.885, "Attack-related events that were auto-closed, same alerts, same prompt, same provider", color=MUTED, fontsize=9.5)
fig.subplots_adjust(left=0.085, right=0.79, top=0.83, bottom=0.13)
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/threshold.png", facecolor=SURFACE)
