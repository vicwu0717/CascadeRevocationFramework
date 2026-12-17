"""Regenerates Figure 1 (revokeCascade gas vs. chain depth) and Figure 2 (proof timing).

Figure 1 uses the four depth measurements reported in the paper (recorded by the
gas benchmark in test/RevocationRegistry.test.js, section 10).
Figure 2 reads circuits/build/bench_results.json (written by scripts/bench_timing_standalone.js).
Usage: python3 figures/plot_figures.py   (requires numpy and matplotlib)
"""
import os
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Figure 1: combined gas vs depth
d = np.array([5, 10, 20, 32]); g = np.array([227629, 386059, 702919, 1083151])
slope, icpt = np.polyfit(d, g, 1)
r2 = 1 - ((g - (slope*d+icpt))**2).sum()/((g-g.mean())**2).sum()
print(slope, icpt, r2)
fig, ax = plt.subplots(figsize=(7.5, 4.6), dpi=200)
ax.bar(d, g/1e3, width=1.8, color="#4C78A8", edgecolor="black", linewidth=0.6, label="Measured gas")
for x, v in zip(d, g):
    ax.text(x, v/1e3 + 18, f"{v:,}", ha="center", va="bottom", fontsize=9)
xx = np.linspace(0, 34, 50)
ax.plot(xx, (slope*xx+icpt)/1e3, "--", color="#E45756", lw=1.6,
        label=f"Linear fit: {slope:,.0f} gas/level (R$^2$ = {r2:.3f})")
ax.set_xticks(d); ax.set_xlim(0, 35)
ax.set_xlabel("Dependency chain depth (levels)")
ax.set_ylabel("Gas consumed by revokeCascade (thousands)")
ax.set_ylim(0, 1250)
ax.grid(axis="y", alpha=0.3); ax.set_axisbelow(True)
ax.legend(loc="upper left", frameon=False, fontsize=9)
fig.tight_layout(); fig.savefig(os.path.join(HERE, "figure1_gas_vs_depth.png")); plt.close(fig)

# Figure 2: proof timing
b = json.load(open(os.path.join(ROOT, "circuits", "build", "bench_results.json")))
w = np.array(b["witness_gen_ms"]["raw"]); p = np.array(b["proof_gen_ms"]["raw"]); v = np.array(b["offchain_verify_ms"]["raw"])
n = len(w); t = np.arange(1, n+1)
fig, (a1, a2) = plt.subplots(1, 2, figsize=(9.5, 4.4), dpi=200, gridspec_kw={"width_ratios": [2.0, 1.2]})
a1.bar(t, w, color="#72B7B2", edgecolor="black", linewidth=0.5, label="Witness generation")
a1.bar(t, p, bottom=w, color="#4C78A8", edgecolor="black", linewidth=0.5, label="Groth16 proof generation")
a1.axhline((w+p).mean(), color="#E45756", ls="--", lw=1.4, label=f"Mean total = {(w+p).mean():,.1f} ms")
a1.set_xticks(t); a1.set_xlabel("Trial"); a1.set_ylabel("Time (ms)")
a1.set_ylim(0, 1900); a1.set_title("Proof generation (total = witness + proof)", fontsize=10)
a1.legend(loc="upper center", ncol=1, frameon=False, fontsize=8.5, bbox_to_anchor=(0.5, 1.0))
a1.grid(axis="y", alpha=0.3); a1.set_axisbelow(True)
a2.bar(t, v, color="#F58518", edgecolor="black", linewidth=0.5)
a2.axhline(v.mean(), color="#E45756", ls="--", lw=1.4, label=f"Mean = {v.mean():.1f} ms")
a2.set_xticks(t); a2.set_xlabel("Trial"); a2.set_ylabel("Time (ms)")
a2.set_ylim(0, 22); a2.set_title("Off-chain proof verification", fontsize=10)
a2.legend(loc="upper right", frameon=False, fontsize=8.5)
a2.grid(axis="y", alpha=0.3); a2.set_axisbelow(True)
fig.tight_layout(); fig.savefig(os.path.join(HERE, "figure2_proof_timing.png")); plt.close(fig)
