#!/usr/bin/env bash
# Full reproduction (~35 min on 2 CPU cores, no GPU). Run from the repo root.
set -euo pipefail
pip install -r requirements.txt
bash scripts/download_data.sh
[ -d data/hf ] || python scripts/download_hf.py
python -m src.build_data          # merge real + synthetic data, decontaminate against sealed benchmarks, group-split
python -m src.clean               # label-noise audit of the in-the-wild prompts
python -m src.train --variant base                # zero-shot: no Hugging Face data
python -m src.train --variant hf --ablate         # shipped model + ablations
python -m src.report                              # figures, tables, operating-point configs
python -m src.obf_eval                            # obfuscation robustness on unseen payloads
python -m src.eval_blind                          # frozen blind set (scored once)
python -m src.needle                              # red-team our own firewall: attacks hidden in long documents; calibrates the segment scan
python -m src.report                              # re-run so RESULTS.md also contains the obfuscation and blind tables
python -m pytest -q tests
echo "demo:  uvicorn app.server:app --port 8000"
