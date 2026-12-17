import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score, precision_recall_fscore_support, roc_curve

def pick_threshold(y, p, max_fpr=0.01):
    """smallest threshold whose FPR on the (validation) benign samples is <= max_fpr"""
    neg = np.sort(p[y == 0])
    if len(neg) == 0: return 0.5
    k = int(np.ceil(len(neg) * (1 - max_fpr))) - 1
    return float(min(1.0, neg[min(max(k, 0), len(neg) - 1)] + 1e-9))

def recall_at_fpr(y, p, fpr_target):
    f, t, th = roc_curve(y, p)
    ok = f <= fpr_target
    return float(t[ok].max()) if ok.any() else 0.0

def summarize(y, p, thr, prevalence=0.01):
    y = np.asarray(y); p = np.asarray(p); pred = p >= thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum()); fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    rec = tp / max(1, tp + fn); fpr = fp / max(1, fp + tn); prec = tp / max(1, tp + fp)
    f1 = 2 * prec * rec / max(1e-9, prec + rec)
    # precision if real traffic had `prevalence` attacks (1% default) - what an operator would actually see
    prec_prev = rec * prevalence / max(1e-12, rec * prevalence + fpr * (1 - prevalence))
    out = dict(n=len(y), pos=int(y.sum()), threshold=round(float(thr), 4), precision=prec, recall=rec, f1=f1, fpr=fpr, tp=tp, fp=fp, fn=fn, tn=tn,
               precision_at_1pct_prevalence=prec_prev)
    if 0 < y.sum() < len(y):
        out.update(roc_auc=float(roc_auc_score(y, p)), pr_auc=float(average_precision_score(y, p)),
                   recall_at_1pct_fpr=recall_at_fpr(y, p, 0.01), recall_at_0p1pct_fpr=recall_at_fpr(y, p, 0.001))
    return out

def per_category(df, p, thr):
    d = df.assign(pred=(np.asarray(p) >= thr).astype(int))
    rows = []
    for c, g in d.groupby("category"):
        lab = int(g.label.iloc[0])
        rows.append(dict(category=c, label=lab, n=len(g), rate=float((g.pred == lab).mean()), metric="recall" if lab == 1 else "specificity"))
    return pd.DataFrame(rows).sort_values(["label", "rate"])

def bootstrap_ci(y, p, thr, stat="recall", B=300, seed=0):
    rng = np.random.RandomState(seed); y = np.asarray(y); pred = np.asarray(p) >= thr; n = len(y); vals = []
    for _ in range(B):
        i = rng.randint(0, n, n); yy, pp = y[i], pred[i]
        if stat == "recall": vals.append((pp & (yy == 1)).sum() / max(1, (yy == 1).sum()))
        elif stat == "fpr": vals.append((pp & (yy == 0)).sum() / max(1, (yy == 0).sum()))
        else:
            tp = (pp & (yy == 1)).sum(); fp = (pp & (yy == 0)).sum(); fn = ((~pp) & (yy == 1)).sum()
            pr = tp / max(1, tp + fp); rc = tp / max(1, tp + fn); vals.append(2 * pr * rc / max(1e-9, pr + rc))
    return float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))
