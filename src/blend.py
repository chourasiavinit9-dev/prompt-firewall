"""python -m src.blend  -- blend the CPU firewall with the Colab transformer scores.
Needs: reports/preds_hf.pkl, data/processed/dataset.csv, colab/transformer_scores.csv, colab/transformer_novel.csv
Blend weight and thresholds are chosen on VALIDATION only; test / OOD / external sets are only evaluated."""
import json, numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from . import evaluate as E

df = pd.read_csv("data/processed/dataset.csv"); df["suspect"] = df.suspect.fillna(False).astype(bool)
P = pd.read_pickle("reports/preds_hf.pkl")["preds"]["FULL_stack"]
tr = pd.read_csv("colab/transformer_scores.csv", index_col=0)["tr_score"]
SETS = ["val", "test", "ood", "ext_deepset", "ext_jackhhao", "ext_safeguard"]
data = {}
for s in SETS:
    d = df[(df.split == s) & ~df.suspect]
    assert len(d) == len(P[s]), (s, len(d), len(P[s]))          # same rows, same order as the CPU pipeline
    keep = d.index.isin(tr.index)                               # rows the Colab run also scored (cleaning was refined after that run)
    if (~keep).sum(): print(f"  {s}: {int((~keep).sum())} of {len(d)} rows not scored by the transformer run - excluded from every column")
    data[s] = (d.label.values[keep], np.asarray(P[s])[keep], tr.loc[d.index[keep]].values)

yv, fv, tv = data["val"]
ws = np.linspace(0, 1, 11)
best = max(ws, key=lambda w: roc_auc_score(yv, w * fv + (1 - w) * tv))   # weight picked by validation AUC
print("chosen weight on CPU firewall:", best)
variants = {"firewall_only": lambda f, t: f, "transformer_only": lambda f, t: t, "blend": lambda f, t: best * f + (1 - best) * t}
out = {"weight_cpu": float(best)}
for name, fn in variants.items():
    thr = E.pick_threshold(yv, fn(fv, tv), 0.01); r = {"threshold": float(thr)}
    for s in SETS[1:]:
        y, f, t = data[s]; r[s] = E.summarize(y, fn(f, t), thr)
    out[name] = r
    print(f"\n== {name} (threshold {thr:.3f}, 1% FPR on val)")
    for s in SETS[1:]:
        m = r[s]; print(f"  {s:13s} F1={m['f1']:.3f} recall={m['recall']:.3f} FPR={m['fpr']:.4f} AUC={m.get('roc_auc', float('nan')):.3f}")
json.dump(out, open("reports/blend.json", "w"), indent=1, default=float)
bl = lambda f, t: best * f + (1 - best) * t
cfg = dict(weight_cpu=float(best), block_threshold=float(E.pick_threshold(yv, bl(fv, tv), 0.01)), flag_threshold=float(E.pick_threshold(yv, bl(fv, tv), 0.05)),
           strict_block_threshold=float(E.pick_threshold(yv, bl(fv, tv), 0.001)), policy="blend of CPU firewall and DistilRoBERTa; thresholds from validation FPR 1% / 5% / 0.1%")
json.dump(cfg, open("models/config_blend.json", "w"), indent=1); print("saved models/config_blend.json", cfg)
print("\nsaved reports/blend.json - if blend does not beat firewall_only on held-out sets, keep the CPU model")
