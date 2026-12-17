"""Saves the three Hugging Face benchmarks as data/hf/<name>_{train,test}.parquet (the names src/build_data.py expects)."""
import os
from datasets import load_dataset
os.makedirs("data/hf", exist_ok=True)
for name, repo in (("deepset", "deepset/prompt-injections"), ("jackhhao", "jackhhao/jailbreak-classification"), ("safeguard", "xTRam1/safe-guard-prompt-injection")):
    ds = load_dataset(repo)
    for part in ("train", "test"):
        ds[part].to_pandas().to_parquet(f"data/hf/{name}_{part}.parquet"); print(name, part, len(ds[part]))
