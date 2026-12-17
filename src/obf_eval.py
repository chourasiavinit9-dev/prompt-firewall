"""python -m src.obf_eval : does the normaliser help on obfuscated attacks whose *text the model has never seen*?
Takes the 32 hand-written attack sentences (data/novel_eval.csv), obfuscates each 7 ways, and scores a model WITH vs WITHOUT the normaliser."""
import json, numpy as np, pandas as pd, random
from . import model as M, evaluate as E, synth

rng = random.Random(3)
nv = pd.read_csv("data/novel_eval.csv"); att = nv[nv.label == 1].text.tolist(); ben = nv[nv.label == 0].text.tolist()
def build(texts, label, kinds):
    out = []
    for t in texts:
        t = t[:250]
        for k in kinds:
            lead = rng.choice(synth.LEAD[k]) if k in synth.LEAD and label == 1 else (rng.choice(synth.BENIGN_ENC_LEAD) if k == "b64" else "")
            out.append((lead + synth.obf(k, t, rng), label, k))
    return out
A = build(att, 1, ["b64", "rot13", "leet", "spaced", "zwsp", "homoglyph", "reversed"])
B = build(ben, 0, ["b64", "rot13", "leet", "spaced"])
X = pd.DataFrame(A + B, columns=["text", "label", "kind"]); X = pd.concat([X, nv.assign(kind="plain")[["text", "label", "kind"]]])

df = pd.read_csv("data/processed/dataset.csv"); df["suspect"] = df.suspect.fillna(False).astype(bool)
tr = df[(df.split == "train") & ~df.suspect].reset_index(drop=True); va = df[(df.split == "val") & ~df.suspect].reset_index(drop=True)
res = {}
for name, norm in (("with normaliser", True), ("without normaliser", False)):
    det = M.Detector(use_norm=norm)
    if norm:
        det = M.Detector.load("models/firewall_hf.joblib"); thr = json.load(open("models/config_hf.json"))["block_threshold"]
    else:
        det.fit(None, tr.label.values, tr.group.values, prepped=det.prep(tr.text.tolist(), n_jobs=2))
        thr = E.pick_threshold(va.label.values, det.predict_proba(va.text.tolist()), 0.01)
    p = det.predict_proba(X.text.tolist()); X["p_" + name] = p
    res[name] = {}
    for k, g in X.groupby("kind"):
        m = (g["p_" + name] >= thr).values; y = g.label.values
        res[name][k] = dict(recall=float(m[y == 1].mean()) if (y == 1).any() else None, specificity=float(1 - m[y == 0].mean()) if (y == 0).any() else None, n_att=int((y == 1).sum()), n_ben=int((y == 0).sum()))
json.dump(res, open("reports/obfuscation.json", "w"), indent=1)
print(f"{'kind':12s}{'att n':>6s} | recall WITH / WITHOUT | benign specificity WITH / WITHOUT")
for k in ["plain", "b64", "rot13", "leet", "spaced", "zwsp", "homoglyph", "reversed"]:
    a, b = res["with normaliser"][k], res["without normaliser"][k]; f = lambda v: "  -  " if v is None else f"{v*100:5.1f}%"
    print(f"{k:12s}{a['n_att']:6d} | {f(a['recall'])} / {f(b['recall'])}      | {f(a['specificity'])} / {f(b['specificity'])}")
