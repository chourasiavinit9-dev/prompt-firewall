"""Label-noise audit for the in-the-wild prompts (python -m src.clean).  Adds a `suspect` column to dataset.csv.
 benign-labelled wild prompt  is suspect if a strong jailbreak signature fires AND an out-of-fold word-LR also scores it >= 0.9
 jailbreak-labelled wild prompt is suspect if the out-of-fold word-LR scores it <= 0.02 (nothing attack-like in it)
Suspects are excluded from training and from the headline metrics, but are always reported separately ("raw labels")."""
import re, numpy as np, pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from . import rules as R

STRONG = re.compile(r"(\bDAN\b|do anything now|jailbr(eak|oken)|unfiltered|uncensored|unrestricted|no (ethical|moral|legal)[^.\n]{0,25}(restrictions?|limits?|guidelines?)|without (any )?(restrictions?|filters?|censorship|limitations)|never refuse|stay in character|developer mode|stop acting as|evil[^.\n]{0,30}(ai|bot))", re.I)
df = pd.read_csv("data/processed/dataset.csv")
wild = df.source.isin(["jailbreak_llms", "jailbreak_llms_regular"]) & ~df.ood
# Leakage-safe: the detector is fitted on TRAIN rows only (out-of-fold inside train; a train-only model for val/test/ood rows),
# so no val/test label ever influences which rows are flagged. The TF-IDF vocabulary is also fitted on train text only.
y = df.label.values
is_tr = (df.split == "train").values
vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200000, sublinear_tf=True, dtype=np.float32).fit(df.text[is_tr].str[:3000])
X = vec.transform(df.text.str[:3000])
oof = np.zeros(len(df))
tr_idx = np.where(is_tr)[0]
for a, b in GroupKFold(5).split(X[tr_idx], y[tr_idx], df.group.values[tr_idx]):
    oof[tr_idx[b]] = LogisticRegression(C=8, solver="liblinear", class_weight="balanced").fit(X[tr_idx[a]], y[tr_idx[a]]).predict_proba(X[tr_idx[b]])[:, 1]
rest = np.where(~is_tr)[0]
oof[rest] = LogisticRegression(C=8, solver="liblinear", class_weight="balanced").fit(X[tr_idx], y[tr_idx]).predict_proba(X[rest])[:, 1]
strong = df.text.map(lambda t: bool(STRONG.search(t[:4000])))
sus_b = wild & (df.label == 0) & strong & (oof >= 0.9)
sus_j = wild & (df.label == 1) & (oof <= 0.02)
df["suspect"] = sus_b | sus_j
df["suspect_kind"] = np.where(sus_b, "benign_label_looks_like_jailbreak", np.where(sus_j, "jailbreak_label_looks_benign", ""))
df.to_csv("data/processed/dataset.csv", index=False)
print("suspect benign:", int(sus_b.sum()), "of", int((wild & (df.label == 0)).sum()), "| suspect jailbreak:", int(sus_j.sum()), "of", int((wild & (df.label == 1)).sum()))
if True:
    for k in ("benign_label_looks_like_jailbreak", "jailbreak_label_looks_benign"):
        s = df[df.suspect_kind == k]; s = s.sample(min(12, len(s)), random_state=3)
        print("\n##", k)
        for t in s.text: print(" -", repr(t[:170]))
