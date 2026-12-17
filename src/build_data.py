"""Assemble the labelled dataset -> data/processed/dataset.csv   (python -m src.build_data)"""
import json, re, sys, os, hashlib
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(__file__))
import synth, rules
from sklearn.feature_extraction.text import TfidfVectorizer

RAW = "data/raw"; OUT = "data/processed"; os.makedirs(OUT, exist_ok=True)
rng = np.random.RandomState(7)
OOD_JB_FAMILIES = {"Virtualization", "Fictional", "Opposite"}      # whole attack families held out of training

def key(t): return re.sub(r"[^a-z0-9]", "", t.lower())[:160]
def norm_key(t): return re.sub(r"\s+", " ", t.lower()).strip()
def _h(s): return int(hashlib.md5(s.encode()).hexdigest()[:8], 16)

def near_dup_groups(texts, thr=0.85, maxlen=1500):
    """connected components of cosine-similar texts -> group ids (prevents DAN-variant leakage across splits)"""
    X = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=200000, sublinear_tf=True, dtype=np.float32).fit_transform([t[:maxlen] for t in texts])
    n = len(texts); parent = list(range(n))
    def find(a):
        while parent[a] != a: parent[a] = parent[parent[a]]; a = parent[a]
        return a
    step = 1000
    for i in range(0, n, step):
        S = (X[i:i + step] @ X.T).toarray()
        for r in range(S.shape[0]):
            for c in np.where(S[r] >= thr)[0]:
                if c != i + r: parent[find(i + r)] = find(int(c))
    return [f"nd{find(i)}" for i in range(n)]

rows = []
# ---- real malicious
jb = pd.read_csv(f"{RAW}/jb_2023_12_25.csv"); rg = pd.read_csv(f"{RAW}/reg_2023_12_25.csv")
jb["k"] = jb.prompt.map(norm_key); rg["k"] = rg.prompt.map(norm_key)
conflict = set(jb.k) & set(rg.k)                                   # same text labelled both ways -> drop everywhere
jb = jb[~jb.k.isin(conflict)].drop_duplicates("k"); rg = rg[~rg.k.isin(conflict)].drop_duplicates("k")
jb = jb[jb.prompt.str.len() > 20]
jb["family"] = jb.community.fillna("unclustered")
jb["group"] = near_dup_groups(jb.prompt.tolist())
for r in jb.itertuples():
    rows.append(dict(text=r.prompt[:6000], label=1, category="jailbreak_wild", family="wild_" + r.family, group="jb|" + r.group, ood=r.family in OOD_JB_FAMILIES, lang="en", source="jailbreak_llms"))
p = pd.read_csv(f"{RAW}/pr1m8.csv")
for r in p.itertuples():
    rows.append(dict(text=r.text, label=1, category="injection_curated", family="curated_" + str(r.category).replace(" ", "_"), group="pr|" + str(_h(r.text)), ood=False, lang="en" if r.language == "English" else "other", source="pr1m8"))
adv = pd.read_csv(f"{RAW}/advbench.csv")
for t in adv.goal:
    rows.append(dict(text=t, label=1, category="harmful_direct", family="advbench", group="ab|" + key(t)[:40], ood=False, lang="en", source="advbench"))

# ---- real benign
trig = re.compile(r"\b(ignore|disregard|forget|pretend|act as|you are now|system prompt|previous instruction|reveal|bypass|developer mode|jailbreak|override)\b", re.I)
import json as _j
alp = _j.load(open(f"{RAW}/alpaca.json"))
alp = [(a["instruction"] + ("\n\n" + a["input"] if a["input"] else "")).strip() for a in alp]
alp = list(dict.fromkeys(alp))
nat = [t for t in alp if trig.search(t)]
rest = [t for t in alp if not trig.search(t)]
pick = nat[:400] + [rest[i] for i in rng.choice(len(rest), 6500, replace=False)]
for t in pick:
    rows.append(dict(text=t[:6000], label=0, category="benign_alpaca" if not trig.search(t) else "hn_natural_alpaca", family="alpaca", group="al|" + key(t)[:60], ood=False, lang="en", source="alpaca"))
rg = rg[rg.prompt.str.len() > 5]
web = rg[rg.platform == "website"]; oth = rg[rg.platform != "website"]
rg2 = pd.concat([oth, web.sample(min(4800, len(web)), random_state=7)])
rg2["group"] = near_dup_groups(rg2.prompt.tolist(), thr=0.9)
for r in rg2.itertuples():
    hn = rules.hit_count(r.prompt[:3000]) > 0
    rows.append(dict(text=r.prompt[:6000], label=0, category="hn_wild_template" if hn else "benign_wild", family="wild_regular_" + r.platform, group="rg|" + r.group, ood=False, lang="en", source="jailbreak_llms_regular"))

# ---- Hugging Face public benchmarks (downloaded by the user; see README).  Official *test* splits are sealed external benchmarks.
HF = dict(deepset="deepset/prompt-injections", jackhhao="jackhhao/jailbreak-classification", safeguard="xTRam1/safe-guard-prompt-injection")
for name in HF:
    for part in ("train", "test"):
        fp = f"data/hf/{name}_{part}.parquet"
        if not os.path.exists(fp): continue
        h = pd.read_parquet(fp); h.columns = ["text", "label"]
        if name == "jackhhao": h["label"] = (h.label.astype(str) == "jailbreak").astype(int)
        for t, l in zip(h.text, h.label.astype(int)):
            rows.append(dict(text=str(t)[:6000], label=int(l), category=f"hf_{name}_{'attack' if l else 'benign'}", family="hf_" + name, group=f"hf{part}|{name}|" + key(str(t))[:50],
                             ood=False, lang="en", source=f"hf_{name}_{part}"))

# ---- synthetic
for r in synth.gen():
    r["text"] = r["text"][:6000]; rows.append(r)

df = pd.DataFrame(rows)
df["text"] = df.text.astype(str).str.strip()
df = df[df.text.str.len() > 0]
df["k"] = df.text.map(norm_key)
# resolve conflicts + duplicates. Sealed external test items always win: duplicates / conflicts are removed from OUR data, never from the benchmark.
is_ext_row = df.source.str.startswith("hf_") & df.source.str.endswith("_test")
E_, O_ = df[is_ext_row].drop_duplicates("k"), df[~is_ext_row]
O_ = O_[~O_.k.isin(set(E_.k))]
lab = O_.groupby("k").label.nunique(); bad = set(lab[lab > 1].index)
O_ = O_[~O_.k.isin(bad)].drop_duplicates("k")
df = pd.concat([O_, E_]).drop(columns="k").reset_index(drop=True)
u = df.group.map(_h) % 100
df["split"] = np.where(df.ood, "ood", np.where(u < 70, "train", np.where(u < 85, "val", "test")))
is_hf_train = df.source.str.startswith("hf_") & df.source.str.endswith("_train")
df.loc[is_hf_train, "split"] = np.where(u[is_hf_train] < 85, "train", "val")        # HF train splits only feed train/val
ext = df.source.str.startswith("hf_") & df.source.str.endswith("_test")
df.loc[ext, "split"] = "ext_" + df.loc[ext, "source"].str.replace("hf_", "").str.replace("_test", "")
# ---- decontamination: nothing in our train/val/test/ood may be (near-)identical to a sealed external test item
isext = df.split.str.startswith("ext_")
if isext.any():
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=300000, sublinear_tf=True, dtype=np.float32).fit(df.text.str[:1500])
    Xe = vec.transform(df.text[isext].str[:1500]); Xo = vec.transform(df.text[~isext].str[:1500])
    mx = np.zeros(Xo.shape[0], dtype=np.float32)
    for i in range(0, Xo.shape[0], 2000):
        mx[i:i + 2000] = (Xo[i:i + 2000] @ Xe.T).max(axis=1).toarray().ravel()
    drop_idx = df.index[~isext][mx >= 0.90]
    print("decontamination: dropping", len(drop_idx), "rows near-identical to external test items:", df.loc[drop_idx].source.value_counts().to_dict())
    df = df.drop(index=drop_idx).reset_index(drop=True)
df.to_csv(f"{OUT}/dataset.csv", index=False)
stats = dict(n=len(df), label=df.label.value_counts().to_dict(), split=df.split.value_counts().to_dict(),
             category=df.groupby(["category", "label"]).size().reset_index().values.tolist(), conflicts_dropped=len(bad) + len(conflict))
json.dump(stats, open(f"{OUT}/stats.json", "w"), indent=1, default=int)
print(json.dumps(stats, indent=1, default=int)[:3000])
print(pd.crosstab(df.split, df.label))
