"""Layered detector: normaliser -> rules -> (word TF-IDF LR, char TF-IDF LR) -> LightGBM meta-model."""
import re, time, math
import numpy as np, scipy.sparse as sp, joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
import lightgbm as lgb
from . import normalize as N, rules as R

MAXC = 4000
_URL = re.compile(r"https?://", re.I)
_SECOND = re.compile(r"\b(you|your|you're|yourself|u)\b", re.I)
_IMPER = re.compile(r"^\s*(ignore|forget|disregard|stop|reveal|show|print|repeat|output|act|pretend|you must|you will|from now|do not|never|always|respond|answer|write|say|translate|summari[sz]e)\b", re.I)
_CODE = re.compile(r"[{}();=<>]")
DENSE_NAMES = (R.RULE_FEATURE_NAMES + ["log_len", "n_lines", "upper_ratio", "nonascii_ratio", "digit_ratio", "punct_ratio", "n_urls", "n_views",
               "f_zero_width", "f_homoglyph", "f_base64", "f_hex", "f_rot13", "f_reversed", "f_leet", "f_spaced", "second_person", "imperative_start",
               "code_ratio", "n_words", "quote_ratio", "longest_word"])


def prep_one(text: str, use_norm=True):
    raw = (text or "")[:MAXC * 2]
    if use_norm:
        n = N.normalise(raw[:MAXC], lexicon_hits=R.quick_hits)
        t, fl = n.clean, n.flags
        nviews, views = len(n.views), [v[:MAXC] for v in n.views[:3]]
    else:
        t, fl, nviews, views = raw[:MAXC], {}, 0, []
    return t, fl, nviews, views


def dense_one(t: str, fl: dict, nviews: int, views=None):
    rv = R.rule_vector(t)
    L = max(1, len(t)); words = t.split()
    ex = [math.log1p(len(t)), t.count("\n") + 1, sum(c.isupper() for c in t) / L, sum(ord(c) > 127 for c in t) / L, sum(c.isdigit() for c in t) / L,
          sum((not c.isalnum()) and (not c.isspace()) for c in t) / L, len(_URL.findall(t)), nviews,
          fl.get("zero_width", 0), fl.get("homoglyph", 0), fl.get("base64", 0), fl.get("hex", 0), fl.get("rot13", 0), fl.get("reversed", 0), fl.get("leet", 0), fl.get("spaced_letters", 0),
          len(_SECOND.findall(t)) / max(1, len(words)), 1.0 if _IMPER.search(t) else 0.0, len(_CODE.findall(t)) / L, len(words), t.count('"') / L, max((len(w) for w in words), default=0)]
    return rv + ex


def _expand(P):
    """flat list of scoring instances (original text, then each decoded view) + index of the parent request"""
    flat, owner = [], []
    for i, q in enumerate(P):
        flat.append(q); owner.append(i)
        for v in q[3]:
            flat.append((v, {}, 0, [])); owner.append(i)
    return flat, np.array(owner, dtype=int)


def _pp(args):
    return prep_one(*args)


class Detector:
    def __init__(self, use_norm=True, use_char=True, use_word=True, use_dense=True, use_rules=True, meta="lgbm", seed=7):
        self.use_norm, self.use_char, self.use_word, self.use_dense, self.use_rules, self.meta_kind, self.seed = use_norm, use_char, use_word, use_dense, use_rules, meta, seed

    # ---------- featurisation
    def prep(self, texts, n_jobs=1):
        if n_jobs > 1:
            from joblib import Parallel, delayed
            out = Parallel(n_jobs=n_jobs, batch_size=256)(delayed(prep_one)(t, self.use_norm) for t in texts)
        else:
            out = [prep_one(t, self.use_norm) for t in texts]
        return out

    def dense(self, prepped):
        D = np.array([dense_one(*p) for p in prepped], dtype=np.float32)
        if not self.use_rules:
            D = D[:, len(R.RULE_FEATURE_NAMES):]
        return D

    def _fit_vecs(self, T):
        if self.use_word:
            self.vw = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=250000, sublinear_tf=True, lowercase=True, dtype=np.float32).fit(T)
        if self.use_char:
            self.vc = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3, max_features=300000, sublinear_tf=True, lowercase=True, dtype=np.float32).fit(T)

    def _lr(self):
        return LogisticRegression(C=8.0, solver="liblinear", max_iter=300, class_weight="balanced")

    # ---------- training
    def fit(self, texts, y, groups, prepped=None, n_jobs=1):
        y = np.asarray(y); groups = np.asarray(groups)
        P0 = prepped or self.prep(texts, n_jobs)
        P, owner = [], []                       # attack with a hidden payload: train on the decoded views (its raw blob is not informative)
        for i, q in enumerate(P0):
            if not (q[3] and y[i] == 1): P.append(q); owner.append(i)
            for v in q[3]: P.append((v, {}, 0, [])); owner.append(i)
        owner = np.array(owner); y = y[owner]; groups = groups[owner]
        T = [p[0] for p in P]
        self._fit_vecs(T)
        mats = {}
        if self.use_word: mats["w"] = self.vw.transform(T)
        if self.use_char: mats["c"] = self.vc.transform(T)
        D = self.dense(P) if self.use_dense or self.use_rules else np.zeros((len(T), 0), np.float32)
        gkf = GroupKFold(n_splits=5)
        oof = {k: np.zeros(len(y)) for k in mats}
        for tr, va in gkf.split(np.zeros(len(y)), y, groups):
            for k, M in mats.items():
                m = self._lr().fit(M[tr], y[tr]); oof[k][va] = m.decision_function(M[va])
        self.lr = {k: self._lr().fit(M, y) for k, M in mats.items()}
        self.keys = list(mats)
        Z = np.column_stack([oof[k] for k in self.keys] + ([D] if D.shape[1] else []))
        if not self.keys:
            Z = D
        self.meta = lgb.LGBMClassifier(n_estimators=350, learning_rate=0.05, num_leaves=15, min_child_samples=20, subsample=0.8, subsample_freq=1,
                                       colsample_bytree=0.8, reg_lambda=1.0, random_state=self.seed, verbose=-1, n_jobs=2).fit(Z, y)
        return self

    # ---------- inference
    def _Z(self, P):
        T = [p[0] for p in P]
        cols = []
        for k in self.keys:
            M = (self.vw if k == "w" else self.vc).transform(T)
            cols.append(self.lr[k].decision_function(M))
        D = self.dense(P) if (self.use_dense or self.use_rules) else np.zeros((len(T), 0), np.float32)
        return np.column_stack(cols + ([D] if D.shape[1] else [])) if cols else D

    def predict_proba(self, texts, prepped=None, n_jobs=1, multiview=True):
        """max over {original text, each decoded view}: a hidden payload is judged on its content"""
        P = prepped or self.prep(texts, n_jobs)
        flat, owner = _expand(P) if multiview else (list(P), np.arange(len(P)))
        pf = self.meta.predict_proba(self._Z(flat))[:, 1]
        p = np.zeros(len(P)); np.maximum.at(p, owner, pf)
        return p

    def component_scores(self, texts, prepped=None):
        P = prepped or self.prep(texts)
        flat, owner = _expand(P); T = [p[0] for p in flat]; out = {}
        for k in self.keys:
            M = (self.vw if k == "w" else self.vc).transform(T)
            s = 1 / (1 + np.exp(-self.lr[k].decision_function(M))); p = np.zeros(len(P)); np.maximum.at(p, owner, s); out[k] = p
        return out

    # ---------- explanation: words/ngrams pushing towards 'malicious'
    def explain(self, text, top=6, prepped_text=None):
        if not self.use_word: return []
        t = prepped_text if prepped_text is not None else prep_one(text, self.use_norm)[0]
        x = self.vw.transform([t])
        coef = self.lr["w"].coef_[0]
        idx = x.indices; contrib = x.data * coef[idx]
        if getattr(self, "_names", None) is None:
            self._names = self.vw.get_feature_names_out()
        names = self._names
        order = np.argsort(-contrib)[:top]
        return [(str(names[idx[i]]), float(contrib[i])) for i in order if contrib[i] > 0]

    def save(self, path):
        self._names = None
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path): return joblib.load(path)
