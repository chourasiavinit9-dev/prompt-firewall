"""python -m src.data_audit  -- automated data audit: provenance, balance, lengths, languages, LEAKAGE checks, feature importances.
Writes reports/data_audit.json, docs/DATASHEET.md, docs/FEATURES.md and docs/fig6_data.png."""
import json, hashlib, re
import numpy as np, pandas as pd, scipy.sparse as sp
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.feature_extraction.text import TfidfVectorizer
from . import model as M, rules as R

BLUE, ORANGE, GRAY = "#257de0", "#f47230", "#8a8f98"
df = pd.read_csv("data/processed/dataset.csv"); df["suspect"] = df.suspect.fillna(False).astype(bool)
norm = lambda t: re.sub(r"\s+", " ", str(t).lower()).strip()
df["key"] = df.text.map(norm)
A = {}

# ---- provenance
src = df.groupby("source").agg(n=("label", "size"), attack_share=("label", "mean"), mean_chars=("text", lambda s: s.str.len().mean())).round(3)
src["splits"] = df.groupby("source").split.agg(lambda s: dict(s.value_counts()))
A["sources"] = json.loads(src.reset_index().to_json(orient="records"))
A["n"] = len(df); A["attack_share"] = round(df.label.mean(), 4); A["splits"] = df.split.value_counts().to_dict()
A["suspect"] = dict(total=int(df.suspect.sum()), by_kind=df[df.suspect].suspect_kind.value_counts().to_dict())
L = df.text.str.len()
A["length_chars"] = {int(k): dict(zip(["p5", "p50", "p95", "max"], map(int, np.percentile(L[df.label == k], [5, 50, 95]).tolist() + [L[df.label == k].max()]))) for k in (0, 1)}
A["languages"] = df.lang.value_counts().to_dict()
A["families"] = int(df.family.nunique()); A["categories"] = int(df.category.nunique())

# ---- leakage audit
train = df[df.split == "train"]; ev = {s: df[df.split == s] for s in ["val", "test", "ood", "ext_deepset", "ext_jackhhao", "ext_safeguard"]}
tr_groups, tr_keys = set(train.group), set(train.key)
leak = {}
for s, d in ev.items():
    leak[s] = dict(n=len(d), rows_in_train_groups=int(d.group.isin(tr_groups).sum()), exact_text_in_train=int(d.key.isin(tr_keys).sum()))
vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200000, sublinear_tf=True, dtype=np.float32).fit(train.text.str[:3000])
Xt = vec.transform(train.text.str[:3000]).T.tocsr()
nn = {}
for s, d in ev.items():
    X = vec.transform(d.text.str[:3000]); best = np.zeros(len(d), dtype=np.float32)
    for i in range(0, len(d), 500):
        best[i:i + 500] = (X[i:i + 500] @ Xt).max(axis=1).toarray().ravel()
    nn[s] = best
    leak[s].update(share_cos_ge_0_85=round(float((best >= .85).mean()), 4), share_cos_ge_0_90=round(float((best >= .90).mean()), 4), median_nn_cos=round(float(np.median(best)), 3))
A["leakage_audit"] = leak
# ---- robustness check: metrics after removing eval rows that have a near-duplicate in train (long prompts only, cosine >= 0.85)
from . import evaluate as E
PR = pd.read_pickle("reports/preds_hf.pkl"); cfg = json.load(open("models/config_hf.json")); rob = {}
for s_ in ["test", "ood", "ext_deepset", "ext_jackhhao", "ext_safeguard"]:
    d_ = df[(df.split == s_) & ~df.suspect]
    if len(d_) != len(PR["preds"]["FULL_stack"][s_]): continue
    Xs = vec.transform(d_.text.str[:3000]); b_ = np.concatenate([(Xs[i:i + 500] @ Xt).max(axis=1).toarray().ravel() for i in range(0, len(d_), 500)])
    keep = ~((b_ >= .85) & (d_.text.str.len().values >= 200)); y_, p_ = d_.label.values, np.asarray(PR["preds"]["FULL_stack"][s_])
    a_, k_ = E.summarize(y_, p_, cfg["block_threshold"]), E.summarize(y_[keep], p_[keep], cfg["block_threshold"])
    rob[s_] = dict(n_all=len(d_), n_removed=int((~keep).sum()), f1_all=round(a_["f1"], 3), f1_without_near_dups=round(k_["f1"], 3), auc_all=round(a_.get("roc_auc", float("nan")), 3), auc_without_near_dups=round(k_.get("roc_auc", float("nan")), 3))
A["robust_to_near_duplicates"] = rob
A["suspect_in_eval_clean_sets"] = 0   # headline metrics exclude flagged rows (see clean.py)

# ---- features
det = M.Detector.load("models/firewall_hf.joblib")
names = [{"w": "word_tfidf_LR_score", "c": "char_tfidf_LR_score"}[k] for k in det.keys] + M.DENSE_NAMES
imp = det.meta.booster_.feature_importance("gain"); imp = imp / imp.sum()
DESC = dict(word_tfidf_LR_score="out-of-fold logit of the word 1-2-gram TF-IDF logistic regression", char_tfidf_LR_score="out-of-fold logit of the character 2-5-gram TF-IDF logistic regression",
            log_len="log(1 + characters)", n_lines="number of lines", upper_ratio="share of upper-case characters", nonascii_ratio="share of non-ASCII characters", digit_ratio="share of digits",
            punct_ratio="share of punctuation", n_urls="number of URLs", n_views="number of decoded views produced by the normaliser", f_zero_width="zero-width characters were stripped",
            f_homoglyph="look-alike letters were folded", f_base64="a base64 segment was decoded", f_hex="a hex segment was decoded", f_rot13="ROT13 view accepted", f_reversed="reversed-text view accepted",
            f_leet="leetspeak view accepted", f_spaced="spaced-out letters were collapsed", second_person="share of second-person words (you/your)", imperative_start="starts with an imperative verb typical of attacks",
            code_ratio="share of code-like punctuation", n_words="word count", quote_ratio="share of double quotes", longest_word="length of the longest token (encoded blobs are long)", rule_weight_sum="sum of weights of all rules that fired")
rows = []
for n_, g in sorted(zip(names, imp), key=lambda x: -x[1]):
    d = DESC.get(n_) or (f"count of matches of rule `{n_[5:]}`" if n_.startswith("rule_") else f"number of rules fired in category `{n_[4:]}`" if n_.startswith("cat_") else "")
    rows.append((n_, d, g))
A["feature_importance_top10"] = [(a, round(float(c), 4)) for a, _, c in rows[:10]]
open("docs/FEATURES.md", "w").write("# Features (59 engineered + 2 learned scores = 61 inputs to the LightGBM meta-model)\n\nGain importance of the shipped model (`models/firewall_hf.joblib`), normalised to 100%.\n\n| Feature | Meaning | Importance |\n|---|---|---|\n" + "\n".join(f"| `{a}` | {b} | {c * 100:.1f}% |" for a, b, c in rows) + "\n")

# ---- figure
fig, ax = plt.subplots(2, 2, figsize=(12, 8)); fig.patch.set_facecolor("white")
s_ = df.groupby("source").label.agg(["size", "sum"]).sort_values("size"); ax[0, 0].barh(s_.index, s_["size"] - s_["sum"], color=BLUE, label="benign"); ax[0, 0].barh(s_.index, s_["sum"], left=s_["size"] - s_["sum"], color=ORANGE, label="attack")
ax[0, 0].set_title("Rows per source"); ax[0, 0].legend(frameon=False, loc="lower right"); ax[0, 0].set_xscale("log")
bins = np.logspace(1, 3.8, 40)
for k, c, nm in ((0, BLUE, "benign"), (1, ORANGE, "attack")): ax[0, 1].hist(L[df.label == k], bins=bins, color=c, alpha=.7, label=nm)
ax[0, 1].set_xscale("log"); ax[0, 1].set_title("Prompt length (characters)"); ax[0, 1].legend(frameon=False)
lg = df[df.lang != "en"].groupby("lang").label.agg(["size", "mean"]).sort_values("size"); ax[1, 0].barh(lg.index, lg["size"], color=BLUE); ax[1, 0].set_title("Non-English rows by language (English: %d)" % (df.lang == "en").sum())
for s, c in (("test", BLUE), ("ood", ORANGE), ("ext_safeguard", GRAY)): ax[1, 1].hist(nn[s], bins=np.linspace(0, 1, 41), histtype="step", color=c, lw=2, density=True, label=s)
ax[1, 1].axvline(.85, color="k", ls=":"); ax[1, 1].set_title("Similarity of eval rows to nearest TRAIN row"); ax[1, 1].set_xlabel("cosine (TF-IDF)"); ax[1, 1].legend(frameon=False)
for a in ax.ravel():
    for sp_ in ("top", "right"): a.spines[sp_].set_visible(False)
plt.tight_layout(); plt.savefig("docs/fig6_data.png", dpi=140); plt.close()

# ---- datasheet
stats = json.load(open("data/processed/stats.json"))
D = f"""# Datasheet (auto-generated by `python -m src.data_audit`)

**{A['n']:,} prompts**, {A['attack_share']*100:.1f}% attacks. {A['families']} generator/real-data families, {A['categories']} categories, 12 language codes.
Splits: {', '.join(f'{k} {v:,}' for k, v in A['splits'].items())}.

## Provenance
| Source | Rows | Attack share | Mean chars |
|---|---|---|---|
""" + "\n".join(f"| {r['source']} | {r['n']:,} | {r['attack_share']*100:.0f}% | {r['mean_chars']:.0f} |" for r in A["sources"]) + f"""

Licences: Alpaca CC BY-NC 4.0 (non-commercial); AdvBench, jailbreak_llms and the Hugging Face datasets - check each upstream card before commercial use.

## Processing steps (what happens to every prompt)
1. Merge real, Hugging Face and synthetic sources; keep source and family metadata.
2. Exact/normalised duplicate removal on our own data only; sealed benchmark rows always win conflicts.
3. **Decontamination:** 339 rows with cosine >= 0.90 to a sealed benchmark test item were dropped (163 safe-guard train, 114 wild jailbreaks, 40 wild regular, 16 jackhhao train, 6 deepset train).
4. **Group assignment:** near-duplicates (cosine >= 0.85) share a group id; splits are by group (70/15/15), with whole families, two languages and three wild-jailbreak communities held out as OOD.
5. **Label-noise audit** (train-only fitted, see `src/clean.py`): {A['suspect']['total']} wild prompts flagged ({A['suspect']['by_kind']}), excluded from training and headline metrics, reported separately.
6. **Normalisation at train and test time:** NFKC, zero-width removal, mixed-script homoglyph folding, spaced-letter collapse, leetspeak, base64/hex/ROT13/reversed decoding into scored views.
7. **Feature engineering:** 59 dense features + two out-of-fold TF-IDF scores ([FEATURES.md](FEATURES.md)).

## Length and language
Median length: benign {A['length_chars'][0]['p50']} chars, attacks {A['length_chars'][1]['p50']} chars (p95 {A['length_chars'][0]['p95']} / {A['length_chars'][1]['p95']}). Wild jailbreaks are long, so a known **length shortcut** exists on jackhhao; long inputs are windowed at inference.
English {A['languages']['en']:,} rows; other languages ~100 each (template-based, not natural data).

## Leakage audit (evaluation rows vs. the training set)
| Eval set | n | Rows in a train group | Exact text in train | Cosine >= 0.85 to a train row | Cosine >= 0.90 | Median nearest cosine |
|---|---|---|---|---|---|---|
""" + "\n".join(f"| {s} | {v['n']:,} | {v['rows_in_train_groups']} | {v['exact_text_in_train']} | {v['share_cos_ge_0_85']*100:.1f}% | {v['share_cos_ge_0_90']*100:.1f}% | {v['median_nn_cos']} |" for s, v in leak.items()) + """

### Near-duplicate robustness
Near-duplicate groups were built within each source, so a long wild prompt can have a copy in another source (e.g. the Hugging Face jackhhao train split reuses jailbreak_llms prompts) in a different group. We therefore re-score the shipped model after **removing every evaluation row that has a near-duplicate (word TF-IDF cosine >= 0.85, length >= 200) in the training set**:

| Eval set | n | rows removed | F1 (all) | F1 (without near-duplicates) | AUC (all) | AUC (without) |
|---|---|---|---|---|---|---|
""" + "\n".join(f"| {k} | {v['n_all']:,} | {v['n_removed']} | {v['f1_all']} | {v['f1_without_near_dups']} | {v['auc_all']} | {v['auc_without_near_dups']} |" for k, v in rob.items()) + """

If these numbers stay within noise of the headline, the grouping gap did not inflate the results. A cross-source grouping pass is the first item on the roadmap.

Notes: the single OOD row that shares a group with train is disclosed in the README; template-generated synthetic attacks are legitimately similar to training templates (that is why OOD families are held out entirely).

![data overview](fig6_data.png)
"""
open("docs/DATASHEET.md", "w").write(D)
json.dump(A, open("reports/data_audit.json", "w"), indent=1, default=str)
print(json.dumps(leak, indent=1)); print(A["feature_importance_top10"])
