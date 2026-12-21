# FILE IN ONE LINE: turns the result tables (CSV) into the graphs used in the
# paper. It only draws; it measures nothing.
"""
Plot the benchmark CSVs into publication figures.

Reads whatever bench_crypto.py and bench_gas.py have written into results/
and renders each to results/figures/ as both PNG at 300 dpi and PDF. The PDF
is vector, so it scales cleanly when dropped into LaTeX.

Missing inputs are skipped with a note rather than crashing, so this runs
usefully before the gas benchmark has ever been against a live chain.

Design rules applied
--------------------
Sensitivity tiers are ordinal, LOW below MEDIUM below HIGH, so they use one
hue stepped light to dark rather than three unrelated colors. Comparisons
between two unrelated things, session versus per record for instance, use two
categorical hues. Both palettes were validated for colorblind separation and
contrast against a white print surface before being used here.

Axes carry at most one scale. Where two measures of different magnitude
belong in one figure they get their own panel rather than a second y axis.

Usage
-----
    python plot_results.py              render everything available
    python plot_results.py --list       show which inputs are present
    python plot_results.py --format png only PNG, skip PDF
"""

# Standard tools plus matplotlib (graphs) and pandas (tables).
import argparse
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # No display on a headless run.

import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import pandas as pd

# Input and output folders.
PROJECT_ROOT = Path(__file__).parent
RESULTS_DIR = PROJECT_ROOT / "results"
FIGURES_DIR = RESULTS_DIR / "figures"

# ---------------------------------------------------------------------------
# Colours used in the graphs.
# Palette
# ---------------------------------------------------------------------------
# Ordinal ramp for sensitivity tiers. One hue, light to dark, so the visual
# order matches the semantic order. Validated: monotone lightness, adjacent
# gaps above 0.06, light end 2.11:1 against white.
TIER_RAMP = {
    1: "#86b6ef",   # LOW
    2: "#2a78d6",   # MEDIUM
    3: "#104281",   # HIGH
}

# Categorical slots for unrelated series. Validated: worst adjacent CVD
# separation 24.7, normal vision 33.6, both well clear of the floors.
SERIES_1 = "#2a78d6"   # blue
SERIES_2 = "#eb6834"   # orange

# Sequential ramp for the access heatmap, blue 100 to 700.
SEQUENTIAL = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf",
              "#184f95", "#0d366b"]

# Chart chrome. Text never wears a series color.
SURFACE = "#ffffff"
INK_PRIMARY = "#0b0b0b"
INK_SECONDARY = "#52514e"
INK_MUTED = "#898781"
GRIDLINE = "#e1e0d9"
BASELINE = "#c3c2b7"


# Common look for all graphs.
def apply_style():
    """Set the recessive chrome once, so every figure matches."""
    plt.rcParams.update({
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "font.family": "sans-serif",
        "font.sans-serif": ["Segoe UI", "DejaVu Sans", "Arial", "sans-serif"],
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "semibold",
        "axes.titlecolor": INK_PRIMARY,
        "axes.labelsize": 10,
        "axes.labelcolor": INK_SECONDARY,
        "axes.edgecolor": BASELINE,
        "axes.linewidth": 0.8,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "xtick.color": INK_MUTED,
        "ytick.color": INK_MUTED,
        "xtick.labelcolor": INK_SECONDARY,
        "ytick.labelcolor": INK_SECONDARY,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "grid.color": GRIDLINE,
        "grid.linewidth": 0.8,
        "legend.frameon": False,
        "legend.fontsize": 9,
        "legend.labelcolor": INK_SECONDARY,
        "figure.dpi": 110,
    })


# Light grid lines.
def recessive_grid(ax, axis="y"):
    """Hairline grid behind the marks."""
    ax.grid(axis=axis, color=GRIDLINE, linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)


# Saves a graph to file.
def save(fig, name, formats):
    """Write a figure in every requested format."""
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    written = []
    for suffix in formats:
        path = FIGURES_DIR / f"{name}.{suffix}"
        fig.savefig(path, dpi=300, bbox_inches="tight")
        written.append(path)
    plt.close(fig)
    return written


# Reads a result table.
def read(name):
    """Read a results CSV, or None if the benchmark has not produced it."""
    path = RESULTS_DIR / name
    if not path.exists():
        return None
    return pd.read_csv(path)


# ---------------------------------------------------------------------------
# 1. Tier distribution
# ---------------------------------------------------------------------------

# Graph: records per tier.
def plot_tier_distribution(formats):
    frame = read("tier_distribution.csv")
    if frame is None:
        return None, "tier_distribution.csv not found"

    fig, ax = plt.subplots(figsize=(7, 3.2))
    recessive_grid(ax, axis="x")

    labels = [f"{row.tier_name}\n{row.cipher}" for row in frame.itertuples()]
    counts = frame["count"].tolist()
    colors = [TIER_RAMP[t] for t in frame["tier"]]

    bars = ax.barh(labels, counts, color=colors, height=0.62, zorder=3)
    total = sum(counts)

    for bar, count in zip(bars, counts):
        share = count / total if total else 0.0
        if count == 0:
            # An empty bar reads as a rendering fault unless it is called out.
            ax.text(total * 0.012, bar.get_y() + bar.get_height() / 2,
                    "0 records - unreachable on this corpus",
                    va="center", ha="left", color=INK_SECONDARY,
                    fontsize=9, style="italic")
        else:
            ax.text(count + total * 0.012, bar.get_y() + bar.get_height() / 2,
                    f"{count:,}  ({share:.1%})", va="center", ha="left",
                    color=INK_SECONDARY, fontsize=9)

    ax.set_xlim(0, total * 1.25)
    ax.set_xlabel("Records")
    ax.set_title(f"Sensitivity tier distribution across {total:,} records")
    ax.invert_yaxis()
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))

    return save(fig, "fig1_tier_distribution", formats), None


# ---------------------------------------------------------------------------
# 2. Score distribution
# ---------------------------------------------------------------------------

# Graph: spread of sensitivity scores.
def plot_score_histogram(formats):
    frame = read("score_histogram.csv")
    if frame is None:
        return None, "score_histogram.csv not found"

    fig, ax = plt.subplots(figsize=(7, 3.6))
    recessive_grid(ax, axis="y")

    width = frame["bin_end"].iloc[0] - frame["bin_start"].iloc[0]
    # Color each bar by the tier its bin falls in, so the ramp carries the
    # same meaning as in figure 1.
    colors = []
    for start in frame["bin_start"]:
        mid = start + width / 2
        colors.append(TIER_RAMP[3] if mid >= 0.65
                      else TIER_RAMP[2] if mid >= 0.35 else TIER_RAMP[1])

    ax.bar(frame["bin_start"] + width / 2, frame["count"], width=width * 0.9,
           color=colors, zorder=3)

    for threshold, label in ((0.35, "MEDIUM"), (0.65, "HIGH")):
        ax.axvline(threshold, color=INK_MUTED, linewidth=1.0,
                   linestyle=(0, (4, 3)), zorder=4)
        ax.text(threshold, ax.get_ylim()[1] * 0.96, f"  {label} threshold",
                color=INK_SECONDARY, fontsize=8, va="top", ha="left")

    # Anchor the note in the empty left half and point right at the first
    # populated bin, so neither the text nor the arrow sits over the bars.
    observed_min = frame.loc[frame["count"] > 0, "bin_start"].min()
    top = ax.get_ylim()[1]
    ax.annotate(
        f"no record scores below {observed_min:.2f}\n"
        f"the LOW tier is unreachable",
        xy=(observed_min, top * 0.30),
        xytext=(0.06, top * 0.55),
        color=INK_SECONDARY, fontsize=9, ha="left", va="center",
        arrowprops=dict(arrowstyle="->", color=INK_MUTED, linewidth=1.0,
                        connectionstyle="arc3,rad=-0.15"),
    )

    ax.set_xlim(0, 1)
    ax.set_xlabel("Data Sensitivity Score")
    ax.set_ylabel("Records")
    ax.set_title("Sensitivity score distribution")
    ax.yaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))

    return save(fig, "fig2_score_distribution", formats), None


# ---------------------------------------------------------------------------
# 3. Component contribution
# ---------------------------------------------------------------------------

# Graph: contribution of each score part.
def plot_components(formats):
    frame = read("component_contributions.csv")
    if frame is None:
        return None, "component_contributions.csv not found"

    fig, ax = plt.subplots(figsize=(7, 3.0))
    recessive_grid(ax, axis="x")

    labels = [f"{row.component}  {row.label}" for row in frame.itertuples()]
    values = frame["mean_weighted"].tolist()

    # One measure across four categories, so one hue. The identity is carried
    # by the axis labels, not by four competing colors.
    bars = ax.barh(labels, values, color=SERIES_1, height=0.6, zorder=3)

    for bar, value, weight in zip(bars, values, frame["weight"]):
        ax.text(value + max(values) * 0.015,
                bar.get_y() + bar.get_height() / 2,
                f"{value:.4f}   of max {weight:.2f}",
                va="center", ha="left", color=INK_SECONDARY, fontsize=9)

    ax.set_xlim(0, max(values) * 1.42)
    ax.set_xlabel("Mean weighted contribution to the score")
    ax.set_title("Which components actually move the score")
    ax.invert_yaxis()

    return save(fig, "fig3_component_contribution", formats), None


# ---------------------------------------------------------------------------
# 4. RSA cost
# ---------------------------------------------------------------------------

# Graph: session keys against per-record RSA.
def plot_rsa_cost(formats):
    frame = read("rsa_cost.csv")
    if frame is None:
        return None, "rsa_cost.csv not found"

    per_record = frame[frame["path"] == "per_record"].sort_values("records")
    session = frame[frame["path"] == "session_based"].sort_values("records")

    # Two measures of different magnitude, so two panels rather than a second
    # y axis on one.
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    positions = range(len(per_record))
    width = 0.38

    panels = [
        (axes[0], "read_seconds", "Read time (seconds)",
         "Decrypting N records", "{:.3f}"),
        (axes[1], "stored_key_bytes", "Stored key bytes",
         "Key material at rest", "{:,.0f}"),
    ]

    for ax, column, ylabel, title, fmt in panels:
        recessive_grid(ax, axis="y")
        ax.bar([p - width / 2 - 0.01 for p in positions], per_record[column],
               width=width, color=SERIES_2, label="Per record wrapping",
               zorder=3)
        ax.bar([p + width / 2 + 0.01 for p in positions], session[column],
               width=width, color=SERIES_1, label="Session based", zorder=3)

        ax.set_yscale("log")
        # Headroom on a log axis, so the callouts never crowd the title.
        low, high = ax.get_ylim()
        ax.set_ylim(low, high * 6)
        ax.set_xticks(list(positions))
        ax.set_xticklabels([f"{n:,}" for n in per_record["records"]])
        ax.set_xlabel("Records")
        ax.set_ylabel(ylabel)
        ax.set_title(title)

    # Speedup called out on the panel it belongs to, not on both. Pinned to a
    # constant height in axes coordinates, since a data relative offset on a
    # log axis scatters the labels and collides with the title.
    for i, (naive, sess) in enumerate(zip(per_record["read_seconds"],
                                          session["read_seconds"])):
        axes[0].annotate(
            f"{naive / sess:.0f}x faster",
            xy=(i, 0.90), xycoords=("data", "axes fraction"),
            ha="center", va="center", color=INK_PRIMARY, fontsize=9,
            fontweight="semibold",
        )

    # One shared legend below the panels, clear of both plot areas.
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncols=2,
               bbox_to_anchor=(0.5, -0.06))
    fig.suptitle("RSA cost, session based versus wrapping every record",
                 fontsize=12, fontweight="semibold", color=INK_PRIMARY, y=1.02)

    return save(fig, "fig4_rsa_cost", formats), None


# ---------------------------------------------------------------------------
# 5. Session rotation
# ---------------------------------------------------------------------------

# Graph: sessions needed.
def plot_session_rotation(formats):
    frame = read("session_rotation.csv")
    if frame is None:
        return None, "session_rotation.csv not found"

    fig, ax = plt.subplots(figsize=(7, 3.4))
    recessive_grid(ax, axis="y")

    corpus = int(frame["corpus_records"].iloc[0])
    labels = [f"{c:,}" for c in frame["max_records_per_session"]]
    wraps = frame["rsa_wraps"].tolist()

    colors = [SERIES_1 if is_default else "#9ec5f4"
              for is_default in frame["is_default"]]
    bars = ax.bar(labels, wraps, color=colors, width=0.6, zorder=3)

    ax.axhline(corpus, color=SERIES_2, linewidth=2.0, zorder=4)
    ax.text(len(labels) - 0.4, corpus * 1.12,
            f"wrapping every record: {corpus:,}",
            color=INK_SECONDARY, fontsize=9, ha="right")

    for bar, wrap_count, is_default in zip(bars, wraps, frame["is_default"]):
        note = f"{wrap_count:,}" + ("  (default)" if is_default else "")
        ax.text(bar.get_x() + bar.get_width() / 2, wrap_count * 1.15, note,
                ha="center", color=INK_SECONDARY, fontsize=9)

    ax.set_yscale("log")
    ax.set_ylim(1, corpus * 3)
    ax.set_xlabel("Session record cap")
    ax.set_ylabel("RSA wrap operations")
    ax.set_title(f"RSA operations to ingest {corpus:,} records")

    return save(fig, "fig5_session_rotation", formats), None


# ---------------------------------------------------------------------------
# 6. Anchor chain scaling
# ---------------------------------------------------------------------------

# Graph: hash chain speed as it grows.
def plot_anchor_scaling(formats):
    frame = read("anchor_scaling.csv").sort_values("records") \
        if read("anchor_scaling.csv") is not None else None
    if frame is None:
        return None, "anchor_scaling.csv not found"

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))

    # Left: absolute time, showing linearity.
    ax = axes[0]
    recessive_grid(ax)
    ax.plot(frame["records"], frame["build_seconds"], color=SERIES_1,
            linewidth=2.0, marker="o", markersize=6, label="Build", zorder=3)
    ax.plot(frame["records"], frame["verify_seconds"], color=SERIES_2,
            linewidth=2.0, marker="s", markersize=6, label="Verify whole chain",
            zorder=3)
    ax.set_xlabel("Records in chain")
    ax.set_ylabel("Seconds")
    ax.set_title("Total time")
    ax.legend(loc="upper left")
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))

    # Right: per record, showing the cost is flat.
    ax = axes[1]
    recessive_grid(ax)
    ax.plot(frame["records"], frame["build_us_per_record"], color=SERIES_1,
            linewidth=2.0, marker="o", markersize=6, label="Build", zorder=3)
    ax.plot(frame["records"], frame["verify_us_per_record"], color=SERIES_2,
            linewidth=2.0, marker="s", markersize=6, label="Verify", zorder=3)
    ax.set_ylim(0, max(frame["build_us_per_record"]) * 1.6)
    ax.set_xlabel("Records in chain")
    ax.set_ylabel("Microseconds per record")
    # Deliberately neutral. Build is flat, verify drifts upward at 10k, so a
    # title claiming flatness would overstate what the measurement shows.
    ax.set_title("Cost per record")
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))

    fig.suptitle("Time-chained hash anchor scaling", fontsize=12,
                 fontweight="semibold", color=INK_PRIMARY, y=1.02)

    return save(fig, "fig6_anchor_scaling", formats), None


# ---------------------------------------------------------------------------
# 7. Access decision matrix
# ---------------------------------------------------------------------------

# Graph: who can access which tier.
def plot_access_matrix(formats):
    frame = read("access_matrix.csv")
    if frame is None:
        return None, "access_matrix.csv not found"

    import numpy as np
    from matplotlib.colors import LinearSegmentedColormap

    cmap = LinearSegmentedColormap.from_list("seq_blue", SEQUENTIAL)
    # A tier with no records has an undefined share, not a zero one. Masking
    # keeps it off the value ramp so it cannot be misread as "denied".
    cmap = cmap.copy()
    cmap.set_bad("#f0efec")

    columns = ["share_low", "share_medium", "share_high"]
    count_columns = ["granted_low", "granted_medium", "granted_high"]
    column_labels = ["LOW", "MEDIUM", "HIGH"]

    tier_frame = read("tier_distribution.csv")
    tier_counts = (
        dict(zip(tier_frame["tier"], tier_frame["count"]))
        if tier_frame is not None else {}
    )
    empty_tiers = {
        index for index, tier in enumerate((1, 2, 3))
        if tier_counts.get(tier, 1) == 0
    }

    matrix = frame[columns].to_numpy(dtype=float)
    mask = np.zeros_like(matrix, dtype=bool)
    for index in empty_tiers:
        mask[:, index] = True
    matrix = np.ma.masked_array(matrix, mask=mask)

    rows = [
        f"{row.role} / {row.purpose}"
        + (f"  ({row.regulation})" if row.regulation != "HIPAA" else "")
        for row in frame.itertuples()
    ]

    fig, ax = plt.subplots(figsize=(7, 4.2))
    mesh = ax.imshow(matrix, cmap=cmap, vmin=0, vmax=1, aspect="auto")

    # A hairline surface gap between cells, so adjacent fills stay separable.
    ax.set_xticks([x - 0.5 for x in range(1, len(columns))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(rows))], minor=True)
    ax.grid(which="minor", color=SURFACE, linewidth=2.0)
    ax.tick_params(which="minor", length=0)

    ax.set_xticks(range(len(columns)))
    ax.set_xticklabels(column_labels)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(rows)

    # Cell values in ink, flipping to white only where the fill is dark.
    for r in range(matrix.shape[0]):
        for c in range(matrix.shape[1]):
            if c in empty_tiers:
                ax.text(c, r, "no records", ha="center", va="center",
                        fontsize=8, style="italic", color=INK_MUTED)
                continue
            value = matrix[r, c]
            ax.text(c, r, f"{value:.0%}", ha="center", va="center",
                    fontsize=9,
                    color="#ffffff" if value > 0.55 else INK_PRIMARY)

    for spine in ax.spines.values():
        spine.set_visible(False)

    bar = fig.colorbar(mesh, ax=ax, fraction=0.035, pad=0.03)
    bar.set_label("Share of records granted", color=INK_SECONDARY, fontsize=9)
    bar.ax.tick_params(labelsize=8, colors=INK_MUTED)
    bar.outline.set_visible(False)
    bar.ax.yaxis.set_major_formatter(
        ticker.FuncFormatter(lambda v, _: f"{v:.0%}"))

    ax.set_xlabel("Sensitivity tier of the record")
    ax.set_title("Share of real records each requester can read")

    return save(fig, "fig7_access_matrix", formats), None


# ---------------------------------------------------------------------------
# 8. Gas costs (only once the chain has been measured)
# ---------------------------------------------------------------------------

# Graph: gas per contract function.
def plot_gas(formats):
    frame = read("gas_summary.csv")
    if frame is None:
        return None, "gas_summary.csv not found, run bench_gas.py against a live chain"

    frame = frame[frame["gas_mean"] > 0].sort_values("gas_mean")

    fig, ax = plt.subplots(figsize=(7, 3.8))
    recessive_grid(ax, axis="x")

    labels = [f"{row.contract}\n{row.function}" for row in frame.itertuples()]
    bars = ax.barh(labels, frame["gas_mean"], color=SERIES_1, height=0.62,
                   zorder=3)

    for bar, value in zip(bars, frame["gas_mean"]):
        ax.text(value + frame["gas_mean"].max() * 0.015,
                bar.get_y() + bar.get_height() / 2, f"{value:,.0f}",
                va="center", ha="left", color=INK_SECONDARY, fontsize=9)

    ax.set_xlim(0, frame["gas_mean"].max() * 1.22)
    ax.set_xlabel("Mean gas used")
    ax.set_title("Gas cost per contract operation")
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))

    return save(fig, "fig8_gas_costs", formats), None


# Graph: upload gas by tier.
def plot_gas_by_tier(formats):
    frame = read("gas_costs.csv")
    if frame is None:
        return None, "gas_costs.csv not found, run bench_gas.py against a live chain"

    subset = frame[(frame["function"] == "uploadRecord") & frame["tier"].notna()]
    if subset.empty:
        return None, "no per tier uploadRecord samples in gas_costs.csv"

    grouped = subset.groupby("tier")["gas_used"].mean().sort_index()

    fig, ax = plt.subplots(figsize=(6, 3.4))
    recessive_grid(ax, axis="y")

    labels = [{1: "LOW", 2: "MEDIUM", 3: "HIGH"}[int(t)] for t in grouped.index]
    colors = [TIER_RAMP[int(t)] for t in grouped.index]
    bars = ax.bar(labels, grouped.values, color=colors, width=0.55, zorder=3)

    for bar, value in zip(bars, grouped.values):
        ax.text(bar.get_x() + bar.get_width() / 2,
                value + grouped.max() * 0.02, f"{value:,.0f}",
                ha="center", color=INK_SECONDARY, fontsize=9)

    spread = grouped.max() - grouped.min()
    ax.set_ylim(0, grouped.max() * 1.18)
    ax.set_xlabel("Sensitivity tier of the record")
    ax.set_ylabel("Mean gas used")
    ax.yaxis.set_major_formatter(ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_title(f"uploadRecord gas is flat across tiers "
                 f"(spread {spread:,.0f} gas)")

    return save(fig, "fig9_gas_by_tier", formats), None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# List of all the graphs.
FIGURES = [
    ("Tier distribution", plot_tier_distribution),
    ("Score distribution", plot_score_histogram),
    ("Component contribution", plot_components),
    ("RSA cost", plot_rsa_cost),
    ("Session rotation", plot_session_rotation),
    ("Anchor scaling", plot_anchor_scaling),
    ("Access matrix", plot_access_matrix),
    ("Gas per operation", plot_gas),
    ("Gas by tier", plot_gas_by_tier),
]


# Draws the graphs that were asked for.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("png", "pdf", "both"),
                        default="both", help="output formats (default both)")
    parser.add_argument("--list", action="store_true",
                        help="show which inputs are present, then exit")
    args = parser.parse_args()

    if args.list:
        print()
        print("Inputs in results/")
        for csv_name in sorted(p.name for p in RESULTS_DIR.glob("*.csv")):
            print(f"  present  {csv_name}")
        for expected in ("gas_costs.csv", "gas_summary.csv"):
            if not (RESULTS_DIR / expected).exists():
                print(f"  MISSING  {expected}")
        print()
        return 0

    formats = ("png", "pdf") if args.format == "both" else (args.format,)
    apply_style()

    print()
    print("Rendering figures")
    print(f"  output: {FIGURES_DIR.relative_to(PROJECT_ROOT)}")
    print(f"  formats: {', '.join(formats)}")
    print()

    rendered = 0
    skipped = []
    for title, func in FIGURES:
        try:
            paths, reason = func(formats)
        except Exception as exc:  # keep one bad figure from killing the rest
            print(f"  [FAIL] {title:24} {exc.__class__.__name__}: {exc}")
            skipped.append((title, str(exc)))
            continue

        if paths is None:
            print(f"  [SKIP] {title:24} {reason}")
            skipped.append((title, reason))
            continue

        names = ", ".join(p.name for p in paths)
        print(f"  [OK]   {title:24} {names}")
        rendered += 1

    print()
    print(f"  {rendered} of {len(FIGURES)} figures rendered")
    if skipped:
        print()
        for title, reason in skipped:
            print(f"  not rendered: {title} - {reason}")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
