#!/usr/bin/env python3
"""Графики для постера и презентации: python charts.py (после experiment.py)."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
plt.rcParams.update({
    "svg.fonttype": "path",
    "font.family": ["Segoe UI", "Arial", "DejaVu Sans"],
    "axes.edgecolor": "#1A1A1A", "text.color": "#111111", "axes.labelcolor": "#111111",
    "xtick.color": "#111111", "ytick.color": "#111111",
})
INK, ACCENT = "#111111", "#166534"
COLORS = {"kb": "#9A9A9A", "build": "#4A4A4A", "age": "#CFCFCF", "prototype": ACCENT}
NAMES = {"kb": "A  список KB", "build": "B  номер сборки", "age": "C  давность", "prototype": "Прототип"}
ORDER = ["kb", "build", "age", "prototype"]


def pct(x):
    return 100 * x if x is not None else 0


def total_chart(summary):
    tot = summary["total"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4))
    panels = [("Найдено уязвимых узлов, %", "recall", "TP", 107),
              ("Ложных срабатываний, %", "fpr", "FP", 167)]
    for ax, (title, key, cnt, den) in zip(axes, panels):
        vals = [pct(tot[m][key]) for m in ORDER]
        bars = ax.barh(range(4), vals, color=[COLORS[m] for m in ORDER], height=0.62, edgecolor=INK, linewidth=0.8)
        ax.set_yticks(range(4))
        ax.set_yticklabels([NAMES[m] for m in ORDER], fontsize=14)
        ax.invert_yaxis()
        ax.set_xlim(0, 120 if key == "recall" else 50)
        ax.set_title(title, fontsize=14.5, loc="left", pad=10, fontweight="bold")
        for i, m in enumerate(ORDER):
            n = tot[m][cnt]
            label = "%.0f%%  (%d из %d)" % (vals[i], n, den if key == "fpr" else tot[m]["TP"] + tot[m]["FN"])
            ax.text(vals[i] + (1.5 if key == "recall" else 0.5), i, label, va="center", fontsize=13)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        ax.tick_params(axis="x", labelsize=12)
    fig.tight_layout()
    for ext in ("svg", "png"):
        fig.savefig(os.path.join(RES, "chart_total.%s" % ext), dpi=200, facecolor="white")
    plt.close(fig)


def checks_chart(summary):
    checks = summary["checks"]
    rows = summary["rows"]
    fig, ax = plt.subplots(figsize=(11, 4.4))
    width = 0.2
    for j, m in enumerate(ORDER):
        xs, vals = [], []
        for i, c in enumerate(checks):
            r = next(x for x in rows if x["check"] == c["id"] and x["method"] == m)
            xs.append(i + (j - 1.5) * width)
            vals.append(pct(r["recall"]))
        ax.bar(xs, vals, width=width * 0.92, color=COLORS[m], edgecolor=INK, linewidth=0.6, label=NAMES[m])
    ax.set_xticks(range(len(checks)))
    ax.set_xticklabels([c["id"].replace("P", "П") for c in checks], fontsize=13)
    ax.set_ylabel("Доля найденных, %", fontsize=12)
    ax.set_ylim(0, 112)
    ax.legend(ncol=4, loc="upper center", frameon=False, fontsize=11, bbox_to_anchor=(0.5, 1.12))
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    for ext in ("svg", "png"):
        fig.savefig(os.path.join(RES, "chart_checks.%s" % ext), dpi=200, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    with open(os.path.join(RES, "summary.json"), encoding="utf-8") as f:
        summary = json.load(f)
    total_chart(summary)
    checks_chart(summary)
    print("графики сохранены в", RES)
