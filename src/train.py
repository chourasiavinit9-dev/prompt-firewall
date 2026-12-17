"""python -m src.train --variant hf|base [--ablate]
 base : trained WITHOUT any Hugging Face data  -> zero-shot transfer to the external benchmarks
 hf   : additionally trained on the benchmarks' official TRAIN splits (their test splits stay sealed)"""
import json, sys, time, os, argparse
import numpy as np, pandas as pd
from . import model as M, evaluate as E

ap = argparse.ArgumentParser(); ap.add_argument("--variant", default="hf"); ap.add_argument("--ablate", action="store_true"); a = ap.parse_args()
V = a.variant; os.makedirs("reports", exist_ok=True); os.makedirs("models", exist_ok=True)
df = pd.read_csv("data/processed/dataset.csv"); df["suspect"] = df.suspect.fillna(False).astype(bool)
if V == "base": df = df[~(df.source.str.startswith("hf_") & ~df.split.str.startswith("ext_"))]       # no HF training data at all
sel = lambda s, clean=True: df[(df.split == s) & (~df.suspect if clean else True)].reset_index(drop=True)
SETS = dict(train=sel("train"), val=sel("val"), test=sel("test"), test_raw=sel("test", False), ood=sel("ood"),
            ext_deepset=sel("ext_deepset"), ext_jackhhao=sel("ext_jackhhao"), ext_safeguard=sel("ext_safeguard"))
nv = pd.read_csv("data/novel_eval.csv"); SETS["novel"] = nv.assign(category=np.where(nv.label == 1, "novel_attack", "novel_benign"))
print(V, {k: len(v) for k, v in SETS.items()}, flush=True)
tr, va = SETS["train"], SETS["val"]

def prep_all(use_norm):
    d = M.Detector(use_norm=use_norm); t0 = time.time()
    P = {k: d.prep(v.text.tolist(), n_jobs=2) for k, v in SETS.items()}
    print("prep norm=", use_norm, round(time.time() - t0, 1), "s", flush=True); return P
PREP = {True: prep_all(True)}
if a.ablate: PREP[False] = prep_all(False)

results, preds = {}, {}
HN = ("hn_", "benign_encoded", "benign_doc", "benign_multilingual")
def evaluate(name, fn):
    s = {k: fn(k) for k in SETS}
    thr = E.pick_threshold(va.label.values, s["val"], 0.01)
    r = {"val_threshold": thr}
    for k in SETS:
        if k in ("train", "val"): continue
        r[k] = E.summarize(SETS[k].label.values, s[k], thr)
    te = SETS["test"]; r["test_ci_recall"] = E.bootstrap_ci(te.label.values, s["test"], thr, "recall"); r["test_ci_fpr"] = E.bootstrap_ci(te.label.values, s["test"], thr, "fpr")
    r["test_ci_f1"] = E.bootstrap_ci(te.label.values, s["test"], thr, "f1")
    hn = te.category.str.startswith(HN).values
    r["test_hard_negative_fpr"] = float((s["test"][hn] >= thr).mean()); r["test_hard_negative_n"] = int(hn.sum())
    results[name] = r; preds[name] = s
    t = r["test"]; ex = " ".join(f"{k[4:7]}={r[k].get('roc_auc', 0):.3f}/{r[k]['f1']:.2f}" for k in ("ext_deepset", "ext_jackhhao", "ext_safeguard"))
    print(f"{name:26s} test F1={t['f1']:.3f} R={t['recall']:.3f} FPR={t['fpr']:.4f} AUC={t['roc_auc']:.4f} | hnFPR={r['test_hard_negative_fpr']:.3f} OODr={r['ood']['recall']:.2f} novelF1={r['novel']['f1']:.2f} | EXT auc/f1 {ex}", flush=True)

def run(name, det, use_norm=True, comp=None, save=None):
    t0 = time.time(); P = PREP[use_norm]
    det.fit(None, tr.label.values, tr.group.values, prepped=P["train"]); print(f"  fit {name} {time.time()-t0:.0f}s", flush=True)
    sc = {k: (det.component_scores(None, prepped=P[k])[comp] if comp else det.predict_proba(None, prepped=P[k])) for k in SETS if k != "train"}
    sc["train"] = np.zeros(len(tr)); evaluate(name, lambda k: sc[k])
    if save: det.save(save)
    return det

def rules_score(k):
    col = M.DENSE_NAMES.index("rule_weight_sum"); D = np.array([M.dense_one(*p) for p in PREP[True][k]]); return np.minimum(D[:, col] / 1.5, 1.0)
rs = {k: rules_score(k) for k in SETS}; evaluate("B0_rules_only", lambda k: rs[k])
full = run("FULL_stack", M.Detector(), save=f"models/firewall_{V}.joblib")
for nm, comp in (("B1_tfidf_word_LR", "w"), ("B2_tfidf_char_LR", "c")):
    sc = {k: full.component_scores(None, prepped=PREP[True][k])[comp] for k in SETS if k != "train"}; sc["train"] = np.zeros(len(tr)); evaluate(nm, lambda k, sc=sc: sc[k])
run("B3_lgbm_features_only", M.Detector(use_word=False, use_char=False))
if a.ablate:
    run("ABL_no_normaliser", M.Detector(use_norm=False), use_norm=False)
    run("ABL_no_char_ngrams", M.Detector(use_char=False)); run("ABL_no_word_ngrams", M.Detector(use_word=False)); run("ABL_no_rule_features", M.Detector(use_rules=False))
json.dump(results, open(f"reports/metrics_{V}.json", "w"), indent=1)
pd.to_pickle(dict(preds=preds, sets=SETS), f"reports/preds_{V}.pkl"); print("done", flush=True)
