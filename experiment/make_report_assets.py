"""Build the comparison table and chart for the report.

Inputs:
  experiment/results/eval_A.json, eval_B.json   (from run_eval.py, initial runs)
  experiment/results/metrics.csv                (filled in by hand: times in minutes, defects)
Outputs:
  experiment/results/comparison_table.md
  experiment/results/comparison_chart.png
"""

import csv
import json
from pathlib import Path

RES = Path(__file__).resolve().parent / "results"
COLORS = {"A": "#257de0", "B": "#f47230"}  # validated categorical slots 1 and 2


def load():
    data = {}
    for x in ("A", "B"):
        ev = json.loads((RES / f"eval_{x}.json").read_text())
        data[x] = {"total": ev["total"], "passed": ev["passed"], "failed": ev["failed"],
                   "tpr": 100.0 * ev["passed"] / ev["total"]}
    with open(RES / "metrics.csv", newline="") as fh:
        for row in csv.DictReader(fh):
            for x in ("A", "B"):
                if row[x].strip() == "":
                    raise SystemExit(f"metrics.csv: '{row['metric']}' for {x} is empty")
                data[x][row["metric"]] = float(row[x])
    for x in data:
        d = data[x]
        d["tdt"] = d["implementation_min"] + d["verification_min"] + d["correction_min"]
    return data


def fmt(v):
    return f"{v:.1f}".rstrip("0").rstrip(".") if isinstance(v, float) else str(v)


def table(d):
    rows = [("Total evaluation tests", "total"), ("Number of passed tests", "passed"),
            ("Number of failed tests", "failed"), ("Test Pass Rate, %", "tpr"),
            ("Number of identified defects", "defects"), ("Implementation time, min", "implementation_min"),
            ("Verification time, min", "verification_min"), ("Correction time, min", "correction_min"),
            ("Total Development Time, min", "tdt")]
    lines = ["| Metric | Exp. A | Exp. B |", "|---|---|---|"]
    lines += [f"| {label} | {fmt(d['A'][k])} | {fmt(d['B'][k])} |" for label, k in rows]
    return "\n".join(lines) + "\n"


def chart(d):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    panels = [("Test Pass Rate, %", "tpr"), ("Identified defects", "defects"),
              ("Total Development Time, min", "tdt")]
    fig, axes = plt.subplots(1, 3, figsize=(10, 3.4))
    for ax, (title, key) in zip(axes, panels):
        vals = [d["A"][key], d["B"][key]]
        bars = ax.bar(["Exp. A\nminimal", "Exp. B\nextended"], vals, width=0.55,
                      color=[COLORS["A"], COLORS["B"]], edgecolor="white", linewidth=2)
        ax.bar_label(bars, labels=[fmt(v) for v in vals], padding=3, fontsize=10, color="#1f1f1f")
        ax.set_title(title, fontsize=11, loc="left", color="#1f1f1f")
        ax.set_ylim(0, 110 if key == "tpr" else max(max(vals) * 1.2, 1))
        if key == "defects":
            ax.yaxis.get_major_locator().set_params(integer=True)
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.spines["bottom"].set_color("#c2c2c2")
        ax.tick_params(axis="y", colors="#6b6b6b", labelsize=8, length=0)
        ax.yaxis.grid(True, color="#e7e7e7", linewidth=0.8)
        ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(RES / "comparison_chart.png", dpi=200)


def main():
    d = load()
    (RES / "comparison_table.md").write_text(table(d))
    chart(d)
    print(table(d))
    print(f"chart -> {RES / 'comparison_chart.png'}")


if __name__ == "__main__":
    main()
