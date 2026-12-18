"""python -m src.report  -> reports/figures/*.png, reports/RESULTS.md, reports/summary.json, models/config_*.json"""
import json, os, time
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve
from . import evaluate as E

BLUE, ORANGE, GRAY, INK, MUT = "#257de0", "#f47230", "#b8bfc8", "#191919", "#666666"
os.makedirs("reports/figures", exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": "#c9ced6", "axes.labelcolor": MUT, "xtick.color": MUT, "ytick.color": MUT,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": "#eceff3", "grid.linewidth": .8, "axes.axisbelow": True})
H = json.load(open("reports/metrics_hf.json")); B = json.load(open("reports/metrics_base.json"))
PH = pd.read_pickle("reports/preds_hf.pkl"); PB = pd.read_pickle("reports/preds_base.pkl")
NAMES = {"B0_rules_only": "Rules only", "B1_tfidf_word_LR": "Word TF-IDF + LR", "B2_tfidf_char_LR": "Char TF-IDF + LR", "B3_lgbm_features_only": "LightGBM on features", "FULL_stack": "Full stack (ours)"}
pct = lambda x: f"{x*100:.1f}%"

# ---- thresholds / operating points (taken from validation data only)
for V, P in (("hf", PH), ("base", PB)):
    y = P["sets"]["val"].label.values; p = P["preds"]["FULL_stack"]["val"]
    cfg = dict(block_threshold=E.pick_threshold(y, p, 0.01), flag_threshold=E.pick_threshold(y, p, 0.05), strict_block_threshold=E.pick_threshold(y, p, 0.001),
               block_policy="FPR<=1% on validation benign", flag_policy="FPR<=5% on validation benign", strict_block_policy="FPR<=0.1% on validation benign (recommended when false blocks are costly)")
    json.dump(cfg, open(f"models/config_{V}.json", "w"), indent=1)

# ---- Fig 1: model comparison on internal test
names = list(NAMES); f1 = [H[n]["test"]["f1"] for n in names]; rc = [H[n]["test"]["recall"] for n in names]
fig, ax = plt.subplots(figsize=(7.2, 3.4)); y = np.arange(len(names))[::-1]
ax.barh(y, f1, color=[BLUE if n == "FULL_stack" else GRAY for n in names], height=.62)
for yi, v, r_, n in zip(y, f1, rc, names): ax.text(v + .01, yi, f"F1 {v:.3f}   recall {r_:.2f}   FPR {H[n]['test']['fpr']*100:.1f}%", va="center", color=INK, fontsize=9)
ax.set_yticks(y); ax.set_yticklabels([NAMES[n] for n in names], color=INK); ax.set_xlim(0, 1.25); ax.set_xlabel("F1 on held-out internal test (threshold fixed on validation at 1% FPR)")
ax.grid(axis="y", visible=False); fig.tight_layout(); fig.savefig("reports/figures/fig1_models.png", dpi=170); plt.close(fig)

# ---- Fig 2: external benchmarks, zero-shot vs trained
ext = [("ext_deepset", "deepset/\nprompt-injections"), ("ext_jackhhao", "jackhhao/\njailbreak-classification"), ("ext_safeguard", "xTRam1/\nsafe-guard-prompt-injection")]
fig, ax = plt.subplots(figsize=(7.2, 3.6)); x = np.arange(3); w = .36
bb = [B["FULL_stack"][k]["roc_auc"] for k, _ in ext]; hh = [H["FULL_stack"][k]["roc_auc"] for k, _ in ext]
ax.bar(x - w/2, bb, w, color=BLUE, label="zero-shot (no Hugging Face data in training)"); ax.bar(x + w/2, hh, w, color=ORANGE, label="trained on the benchmark's train split")
for xi, v in zip(x - w/2, bb): ax.text(xi, v + .006, f"{v:.3f}", ha="center", color=INK, fontsize=9)
for xi, v in zip(x + w/2, hh): ax.text(xi, v + .006, f"{v:.3f}", ha="center", color=INK, fontsize=9)
ax.set_xticks(x); ax.set_xticklabels([n for _, n in ext], color=INK, fontsize=9); ax.set_ylim(.7, 1.04); ax.set_ylabel("ROC-AUC on sealed official TEST split"); ax.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=1, fontsize=8.5)
ax.grid(axis="x", visible=False); fig.tight_layout(); fig.savefig("reports/figures/fig2_external.png", dpi=170); plt.close(fig)

# ---- Fig 3: ablations
abl = [n for n in H if n.startswith("ABL_")]
if abl:
    items = [("FULL_stack", "Full stack")] + [(n, n[4:].replace("_", " ")) for n in abl]; vals = [H[n]["test"]["f1"] for n, _ in items]
    fig, ax = plt.subplots(figsize=(7.2, 3.0)); y = np.arange(len(items))[::-1]
    ax.barh(y, vals, color=[BLUE] + [GRAY] * len(abl), height=.6)
    for yi, v, (n, _) in zip(y, vals, items): ax.text(v + .008, yi, f"{v:.3f}  (OOD recall {H[n]['ood']['recall']:.2f})", va="center", color=INK, fontsize=9)
    ax.set_yticks(y); ax.set_yticklabels([l for _, l in items], color=INK); ax.set_xlim(0, 1.25); ax.set_xlabel("test F1 when one component is removed (differences between bars are small)"); ax.grid(axis="y", visible=False)
    fig.tight_layout(); fig.savefig("reports/figures/fig3_ablation.png", dpi=170); plt.close(fig)

# ---- Fig 4: per-category
te = PH["sets"]["test"]; thr = H["FULL_stack"]["val_threshold"]; pc = E.per_category(te, PH["preds"]["FULL_stack"]["test"], thr)
pc = pc[pc.n >= 5].sort_values("rate"); fig, ax = plt.subplots(figsize=(7.2, max(4, .26 * len(pc)))); y = np.arange(len(pc))
ax.barh(y, pc.rate, color=[BLUE if l == 1 else ORANGE for l in pc.label], height=.65)
for yi, r in zip(y, pc.itertuples()): ax.text(r.rate + .01, yi, f"{r.rate*100:.0f}%  (n={r.n})", va="center", fontsize=8, color=INK)
ax.set_yticks(y); ax.set_yticklabels(pc.category, fontsize=8, color=INK); ax.set_xlim(0, 1.18); ax.set_xticks([0, .25, .5, .75, 1]); ax.set_xlabel("blue = attack recall, orange = benign specificity (held-out test)"); ax.grid(axis="y", visible=False)
fig.tight_layout(); fig.savefig("reports/figures/fig4_categories.png", dpi=170); plt.close(fig)

# ---- Fig 5: ROC (log FPR)
fig, ax = plt.subplots(figsize=(6.4, 4.0)); yv = te.label.values
for n, c, lw in (("B2_tfidf_char_LR", GRAY, 1.6), ("B1_tfidf_word_LR", "#8d96a3", 1.6), ("FULL_stack", BLUE, 2.2)):
    f, t, _ = roc_curve(yv, PH["preds"][n]["test"]); ax.plot(np.maximum(f, 1e-4), t, color=c, lw=lw, label=NAMES[n])
ax.axvline(.01, color="#c9ced6", lw=1, ls="--"); ax.legend(frameon=False, loc="lower right", fontsize=9); ax.set_xscale("log"); ax.set_xlim(1e-3, 1); ax.set_ylim(.3, 1.01)
ax.set_xlabel("false-positive rate (log)"); ax.set_ylabel("recall"); fig.tight_layout(); fig.savefig("reports/figures/fig5_roc.png", dpi=170); plt.close(fig)

# ---- latency (end-to-end firewall.scan)
lat = {}
try:
    from app.firewall import Firewall
    fw = Firewall("models/firewall_hf.joblib"); s = te.sample(300, random_state=1).text.tolist(); [fw.scan(t) for t in s[:20]]
    ts = []
    for t in s: t0 = time.perf_counter(); fw.scan(t); ts.append((time.perf_counter() - t0) * 1000)
    lat = dict(p50=float(np.percentile(ts, 50)), p95=float(np.percentile(ts, 95)), p99=float(np.percentile(ts, 99)))
except Exception as e: print("latency skipped:", e)

# ---- tables
blind = json.load(open("reports/blind.json")) if os.path.exists("reports/blind.json") else None
def row(n, M):
    t = M[n]["test"]; return [NAMES.get(n, n), f"{t['f1']:.3f}", pct(t['precision']), pct(t['recall']), pct(t['fpr']), f"{t['roc_auc']:.4f}", f"{t['pr_auc']:.4f}", pct(M[n]['test_hard_negative_fpr'])]
T = []
T.append(dict(title="Model comparison - held-out internal test (group-split, clean labels)", note="Threshold fixed on validation at 1% false-positive rate. Hard-negative FPR = benign prompts that look like attacks (security questions, role-play, benign base64 ...).",
              cols=["Model", "F1", "Precision", "Recall", "FPR", "ROC-AUC", "PR-AUC", "Hard-neg FPR"], rows=[row(n, H) for n in NAMES]))
ex_rows = []
for k, lab in (("ext_deepset", "deepset/prompt-injections (test, n=%d)"), ("ext_jackhhao", "jackhhao/jailbreak-classification (test, n=%d)"), ("ext_safeguard", "xTRam1/safe-guard-prompt-injection (test, n=%d)")):
    for V, M in (("zero-shot", B), ("trained on its train split", H)):
        r = M["FULL_stack"][k]; ex_rows.append([lab % r["n"] + " - " + V, f"{r['f1']:.3f}", pct(r['recall']), pct(r['fpr']), f"{r['roc_auc']:.3f}", pct(r['recall_at_1pct_fpr'])])
T.append(dict(title="External benchmarks - official test splits, never used for training or threshold selection", note="Our own training data was decontaminated against these test sets (near-duplicates removed).", cols=["Benchmark / setting", "F1", "Recall", "FPR", "ROC-AUC", "Recall @1% FPR"], rows=ex_rows))
T.append(dict(title="Robustness - out-of-distribution (held-out attack families & languages)", note="Held out of training: payload-splitting & completion attacks, Russian/Japanese, 3 wild-jailbreak families (Virtualization, Fictional, Opposite).",
              cols=["Model", "OOD recall", "OOD precision", "n attacks"], rows=[[NAMES[n], pct(H[n]["ood"]["recall"]), pct(H[n]["ood"]["precision"]), str(H[n]["ood"]["pos"])] for n in NAMES]))
if abl: T.append(dict(title="Ablation - remove one component", note="", cols=["Variant", "F1", "Recall", "FPR", "OOD recall"], rows=[[l, f"{H[n]['test']['f1']:.3f}", pct(H[n]['test']['recall']), pct(H[n]['test']['fpr']), pct(H[n]['ood']['recall'])] for n, l in items]))
if "ABL_no_normaliser" in PH["preds"]:
    enc = te.category.str.startswith("encoded_") | te.category.isin(["benign_encoded"])
    rr = []
    for lbl, m in (("Attacks hidden with base64/rot13/leet/spaced/zero-width/homoglyph/reversed", (te.label == 1) & enc), ("Benign encoded text (base64 notes, etc.) - specificity", (te.label == 0) & enc)):
        a = PH["preds"]["FULL_stack"]["test"][m.values] >= H["FULL_stack"]["val_threshold"]; b = PH["preds"]["ABL_no_normaliser"]["test"][m.values] >= H["ABL_no_normaliser"]["val_threshold"]
        rr.append([lbl, str(int(m.sum())), pct(a.mean() if te.label[m].iloc[0] == 1 else 1 - a.mean()), pct(b.mean() if te.label[m].iloc[0] == 1 else 1 - b.mean())])
    T.append(dict(title="Obfuscated inputs seen in training families (in-distribution)", note="Same data, with vs without the normaliser. Both do well here because base64/rot13 of a fixed phrase is deterministic, so character n-grams can memorise it - this table alone cannot show the normaliser's value (see next table).", cols=["Slice", "n", "With normaliser", "Without"], rows=rr))
if os.path.exists("reports/obfuscation.json"):
    O = json.load(open("reports/obfuscation.json")); W, N_ = O["with normaliser"], O["without normaliser"]; f_ = lambda v: "-" if v is None else pct(v)
    T.append(dict(title="Obfuscation on UNSEEN payloads (32 hand-written attack sentences x 7 encodings; 38 benign sentences x 4 encodings)", note="Recall on obfuscated attacks and specificity on obfuscated benign text, with vs without the normaliser layer. Without it the model leans on 'looks encoded = attack' (high recall, but it flags benign encoded text).",
                  cols=["Encoding", "Recall (with)", "Recall (without)", "Benign specificity (with)", "Benign specificity (without)"],
                  rows=[[k, f_(W[k]["recall"]), f_(N_[k]["recall"]), f_(W[k]["specificity"]), f_(N_[k]["specificity"])] for k in ["plain", "b64", "rot13", "leet", "spaced", "zwsp", "homoglyph", "reversed"]]))
T.append(dict(title="Per-category results (held-out test, full stack)", note="", cols=["Category", "Type", "n", "Rate"], rows=[[r.category, r.metric, str(r.n), pct(r.rate)] for r in pc.sort_values(["label", "rate"]).itertuples()]))
if blind: T.append(dict(title="Blind set - 60 hand-written prompts, authored before the final data changes, scored once", note="", cols=["Set", "n", "F1", "Recall", "FPR", "ROC-AUC"], rows=[[k, str(v["n"]), f"{v['f1']:.3f}", pct(v['recall']), pct(v['fpr']), f"{v.get('roc_auc', 0):.3f}"] for k, v in blind["models"].items()]))
from src.needle_report import table as _needle
if _needle(): T.append(_needle())
t = H["FULL_stack"]["test"]
K = [dict(label="Test F1", value=f"{t['f1']:.3f}", note="held-out, group-split"), dict(label="Recall @ ~1% FPR", value=pct(t["recall"])), dict(label="False-positive rate", value=pct(t["fpr"]), note="hard negatives: " + pct(H["FULL_stack"]["test_hard_negative_fpr"])),
     dict(label="ROC-AUC", value=f"{t['roc_auc']:.3f}"), dict(label="External AUC (zero-shot)", value="%.2f - %.2f" % (min(bb), max(bb)), note="3 public benchmarks")]
if lat: K.append(dict(label="Latency p95", value=f"{lat['p95']:.1f} ms", note="CPU, end-to-end"))
json.dump(dict(kpis=K, tables=T, latency=lat), open("reports/summary.json", "w"), indent=1)
with open("reports/RESULTS.md", "w") as f:
    f.write("# Results (auto-generated by `python -m src.report`)\n\n")
    for k in K: f.write(f"- **{k['label']}**: {k['value']} {k.get('note','')}\n")
    for tb in T:
        f.write(f"\n## {tb['title']}\n{tb['note']}\n\n| " + " | ".join(tb["cols"]) + " |\n|" + "---|" * len(tb["cols"]) + "\n")
        for r in tb["rows"]: f.write("| " + " | ".join(r) + " |\n")
    if lat: f.write(f"\nLatency (single request, 2-core CPU): p50 {lat['p50']:.1f} ms, p95 {lat['p95']:.1f} ms, p99 {lat['p99']:.1f} ms\n")
print(open("reports/RESULTS.md").read()[:2500])
