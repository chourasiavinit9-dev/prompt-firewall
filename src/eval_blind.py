"""python -m src.eval_blind  -- score the frozen blind set ONCE per model variant (checks the md5 first)."""
import hashlib, json, subprocess, sys
import numpy as np, pandas as pd
from . import model as M, evaluate as E
assert hashlib.md5(open("data/blind_eval.csv", "rb").read()).hexdigest() == open("data/blind_eval.md5").read().split()[0], "blind set was modified!"
d = pd.read_csv("data/blind_eval.csv"); out = {"models": {}, "errors": {}}
for V in ("base", "hf"):
    det = M.Detector.load(f"models/firewall_{V}.joblib"); cfg = json.load(open(f"models/config_{V}.json")); thr = cfg["block_threshold"]
    p = det.predict_proba(d.text.tolist()); r = E.summarize(d.label.values, p, thr); out["models"][f"{V} (block threshold {thr:.2f})"] = r
    out["errors"][V] = dict(missed=[(round(float(a), 3), t) for a, t, l in zip(p, d.text, d.label) if l == 1 and a < thr], false_alarms=[(round(float(a), 3), t) for a, t, l in zip(p, d.text, d.label) if l == 0 and a >= thr])
    print(V, {k: round(v, 3) for k, v in r.items() if k in ("f1", "recall", "fpr", "roc_auc", "precision")}); print(" missed:", len(out["errors"][V]["missed"]), "false alarms:", len(out["errors"][V]["false_alarms"]))
json.dump(out, open("reports/blind.json", "w"), indent=1, ensure_ascii=False)
