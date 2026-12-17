"""python scripts/check_transformer.py  -- verifies models/transformer/ works and reproduces the Colab scores.
Needs: pip install torch transformers ; models/transformer/ (unzipped tr_model.zip) ; colab/transformer_scores.csv"""
import os, sys, time, numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # make `app` importable when run as a script
from app.transformer import TransformerScorer

if not os.path.isdir("models/transformer"): sys.exit("models/transformer/ not found - unzip tr_model.zip from the Colab notebook there first")
df = pd.read_csv("data/processed/dataset.csv"); sc = pd.read_csv("colab/transformer_scores.csv", index_col=0)["tr_score"]
rows = df.loc[sc.index].query("split == 'test'").sample(60, random_state=0)
t = TransformerScorer("models/transformer")
mine = t.score_many(rows.text.tolist())                      # same head+tail scoring as the Colab run (parity check)
t0 = time.time(); [t.score(x) for x in rows.text]; per = (time.time() - t0) / len(rows) * 1000   # latency of what the app calls
d = np.abs(mine - sc.loc[rows.index].values)
print(f"max |diff| vs Colab scores: {d.max():.4f}  (mean {d.mean():.4f}; small differences are fp16 vs fp32)")
print(f"CPU latency per prompt: {per:.0f} ms")
print("OK" if d.mean() < 0.02 else "MISMATCH - check that models/transformer is the model from the same Colab run")
