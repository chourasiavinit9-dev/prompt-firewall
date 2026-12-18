# Evidence for each judging criterion

Every number here is measured and comes from a file in this repo. Limitations are listed in the [README](README.md#limitations-please-read).

| Criterion (weight) | Evidence | Headline number |
|---|---|---|
| **AI/ML approach & model selection** (20) | [README: how it works, ablation](README.md#ablation-and-baselines-held-out-test), [`MODEL_CARD.md`](docs/MODEL_CARD.md), [`ARCHITECTURE.md`](docs/ARCHITECTURE.md), transformer experiment ([README](README.md#experiment-adding-a-fine-tuned-transformer-offline-colabtransformer_addonipynb--srcblendpy)) | Full stack F1 0.891 vs rules 0.204 / word TF-IDF 0.886 / char TF-IDF 0.855; gain over word TF-IDF not significant (paired bootstrap, 95% CI -0.007 to +0.018) |
| **Problem understanding** (15) | [`PROBLEM_ALIGNMENT.md`](docs/PROBLEM_ALIGNMENT.md), [`THREAT_MODEL.md`](docs/THREAT_MODEL.md), [operating points](README.md#operating-points-choose-per-product) | 12 requirements, each mapped to code and a test; precision at 1% attack prevalence 35.3% (default) vs 88.0% (strict) |
| **Evaluation & performance** (15) | [`reports/RESULTS.md`](reports/RESULTS.md), [`fig5_roc.png`](docs/fig5_roc.png) | Test F1 0.891 (95% CI 0.870-0.908), FPR 1.6%; sealed benchmarks zero-shot AUC 0.884 / 0.949 / 0.939; blind set F1 0.909, 0/30 benign blocked |
| **Implementation** (15) | [`CODE_QUALITY.md`](docs/CODE_QUALITY.md), [`TESTING.md`](docs/TESTING.md), [`test-results.txt`](test-results.txt), [`EFFICIENCY.md`](docs/EFFICIENCY.md) | 43 tests passing locally, CI green on every push; p50 3.8 ms, p95 50.1 ms on a 2-core CPU; 5.3 MB model |
| **Data processing & features** (10) | [`DATASHEET.md`](docs/DATASHEET.md), [`FEATURES.md`](docs/FEATURES.md), [`tests/test_data.py`](tests/test_data.py) | 32,751 samples; 339 rows decontaminated against sealed benchmarks; group-aware splits; label-noise audit fitted on training rows only; 5 leakage tests |
| **Practical application** (10) | [README: use it in your own app](README.md#use-it-in-your-own-app), [gateway](README.md#protecting-gateway-for-a-real-llm-ollama-gemini-openai-compatible), [`SECURITY.md`](docs/SECURITY.md) | `Guard.protect()` in one call; OpenAI-compatible gateway; 3 threshold profiles + monitor mode; CLI exit codes; Assess-a-target tab |
| **Presentation** (10) | [`PITCH.md`](docs/PITCH.md), [`SLIDES.md`](docs/SLIDES.md), [`DEMO_CHECKLIST.md`](docs/DEMO_CHECKLIST.md) | 8-minute script with a demo chip for every attack type |
| **Documentation & reproducibility** (5) | this page, [`run_all.sh`](run_all.sh), [`scripts/restore_dataset.sh`](scripts/restore_dataset.sh) | full pipeline reruns in ~35 min on 2 CPU cores; seeded; md5-frozen blind set |
