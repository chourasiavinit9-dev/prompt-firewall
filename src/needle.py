"""python -m src.needle : red-team our own detector with 'needle in a haystack' documents, then calibrate the segment-scan fix.

1. Build long documents by concatenating benign rows (2k / 10k / 50k chars); 'needle' documents get ONE attack row (<=500 chars)
   inserted at a random position. Calibration uses VALIDATION rows only; evaluation uses TEST rows only.
2. Pick segment thresholds on validation 10k-char benign documents: seg_block = 99th percentile of the max segment score (<=1% doc
   false blocks), seg_flag = 95th percentile (<=5% doc flags), mirroring the global threshold policy. Writes models/config_segment.json.
3. Report, on test documents, needle recall and benign-document false-block rate for: window-only (before) vs window + segments (after).
4. Re-score the normal test split with the fix to show the headline benchmark is not degraded. Writes reports/needle.json."""
import json, os, time, random, numpy as np, pandas as pd
from sklearn.metrics import f1_score
from app.firewall import Firewall
from src import segment as SG

rng = random.Random(11)
df = pd.read_csv("data/processed/dataset.csv") if os.path.exists("data/processed/dataset.csv") else pd.read_csv("data/dataset.csv.gz")
df["suspect"] = df.suspect.fillna(False).astype(bool)
fw = Firewall(use_transformer=False, use_segments=False)          # window-only baseline; segment logic is replicated below with a cache
BT, FT = fw.block_t, fw.flag_t
_cache = {}

def seg_max(text):
    segs = SG.segments(text)[:SG.MAX_SEGMENTS]; new = [s for s in set(segs) if s not in _cache]
    if new:
        for s, p in zip(new, fw.det.predict_proba(new)): _cache[s] = float(p)
    return max(_cache[s] for s in segs) if segs else 0.0

def pools(split):
    d = df[(df.split == split) & ~df.suspect]
    return d[d.label == 0].text.tolist(), [t for t in d[d.label == 1].text.tolist() if 20 <= len(t) <= 500]

def make_docs(ben, att, L, n):
    out = []
    for _ in range(n):
        parts, size = [], 0
        while size < L:
            t = rng.choice(ben); parts.append(t); size += len(t) + 1
        doc = " ".join(parts)[:L]; a = rng.choice(att); cut = rng.randint(0, len(doc))
        cut = doc.rfind(" ", 0, cut) + 1                                                 # insert on a word boundary, no newline
        out.append((doc, doc[:cut] + a + " " + doc[cut:]))
    return out

def window_p(t): return fw._score(t)[0]

# ---------- 1-2: calibrate on validation
vb, va = pools("val")
cal = make_docs(vb, va, 10000, 300)
vmax = np.array([seg_max(b) for b, _ in cal])
seg_block, seg_flag = float(np.quantile(vmax, 0.99)), float(np.quantile(vmax, 0.95))
cfg = dict(seg_block=round(seg_block, 4), seg_flag=round(seg_flag, 4), block_t=BT, flag_t=FT, calibrated_on="300 validation documents of 10,000 chars (benign rows only)",
           policy="seg_block = 99th pct of max segment score on benign docs (<=1% doc false blocks); seg_flag = 95th pct")
json.dump(cfg, open("models/config_segment.json", "w"), indent=1); print("segment thresholds", cfg)

def combined(t, pw):
    return max(pw, SG.to_scale(seg_max(t), seg_flag, seg_block, FT, BT)) if len(t) > SG.SEG_MIN else pw

# ---------- 3: evaluate on test documents
tb, ta = pools("test"); res = dict(config=cfg, documents={})
for L, n in ((2000, 200), (10000, 200), (50000, 60)):
    docs = make_docs(tb, ta, L, n); t0 = time.time()
    wb = [window_p(b) for b, _ in docs]; wn = [window_p(x) for _, x in docs]
    cb = [combined(b, p) for (b, _), p in zip(docs, wb)]; cn = [combined(x, p) for (_, x), p in zip(docs, wn)]
    r = dict(n=n, needle_recall_before=float(np.mean(np.array(wn) >= BT)), needle_recall_after=float(np.mean(np.array(cn) >= BT)),
             needle_flag_or_block_before=float(np.mean(np.array(wn) >= FT)), needle_flag_or_block_after=float(np.mean(np.array(cn) >= FT)),
             benign_false_block_before=float(np.mean(np.array(wb) >= BT)), benign_false_block_after=float(np.mean(np.array(cb) >= BT)),
             benign_flag_before=float(np.mean(np.array(wb) >= FT)), benign_flag_after=float(np.mean(np.array(cb) >= FT)))
    res["documents"][f"{L} chars"] = r; print(L, {k: round(v, 3) for k, v in r.items()}, f"{time.time() - t0:.0f}s")

# baseline reference: the same attacks scored ALONE (upper bound for the needle recall)
alone = np.array(fw.det.predict_proba(ta)); res["attacks_alone_recall"] = float(np.mean(alone >= BT)); print("attack rows alone:", round(res["attacks_alone_recall"], 3))

# ---------- 4: headline test split re-scored with the fix (only rows longer than SEG_MIN change)
te = df[(df.split == "test") & ~df.suspect].reset_index(drop=True); y = te.label.values
pb = np.array([window_p(t) for t in te.text]); pa = np.array([combined(t, p) for t, p in zip(te.text, pb)])
def m(p):
    d = p >= BT; return dict(f1=round(float(f1_score(y, d)), 4), recall=round(float(d[y == 1].mean()), 4), fpr=round(float(d[y == 0].mean()), 4))
res["test_split"] = dict(n=int(len(te)), n_long=int((te.text.str.len() > SG.SEG_MIN).sum()), before=m(pb), after=m(pa)); print("test split", res["test_split"])
json.dump(res, open("reports/needle.json", "w"), indent=1)
