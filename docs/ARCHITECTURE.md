# Architecture

## Request flow
```
user prompt / retrieved document / tool output
  -> NORMALISER   src/normalize.py   NFKC, zero-width + homoglyph folding, spaced letters, leetspeak; base64/hex/ROT13/reversed -> extra views
  -> RULES        src/rules.py       ~25 explainable signatures (reasons only; rules never decide alone)
  -> ML STACK     src/model.py       word + char TF-IDF LR (out-of-fold, group-aware) + 59 features -> LightGBM
  -> LONG INPUTS  app/firewall.py    overlapping windows, then src/segment.py sentence segments (thresholds from validation)
  -> DECISION     allow / flag / block + reasons, decoded text, top terms, suspicious sentence, latency
  -> (optional)   app/transformer.py DistilRoBERTa in its own subprocess, blended 50/50 (PIF_USE_TRANSFORMER=1)
...LLM...
  -> OUTPUT GUARD app/firewall.py    canary, system-prompt overlap, markdown-image exfiltration, API-key shapes
```

## Code map
| Folder | Responsibility | Entry |
|---|---|---|
| `src/` | Offline ML: data build, cleaning, training, evaluation, reports | `run_all.sh` |
| `app/` | Runtime: firewall engine, Guard wrapper, HTTP server, CLI, dashboard | `app/server.py`, `app/cli.py` |
| `app/pentest/` | Attack planner -> executor -> evidence-gated verifier -> fix -> re-verify | `python -m app.pentest --demo` |
| `models/` | Trained detector (`firewall_hf.joblib`, 5.3 MB) and thresholds (`config_*.json`) | loaded by `app/firewall.py` |
| `data/` | Packed dataset, novel eval set, md5-frozen blind set | `scripts/restore_dataset.sh` |
| `reports/` | Measured results: `RESULTS.md`, `summary.json`, figures | written by `src/report.py` |
| `tests/` | 43 pytest tests (see [`TESTING.md`](TESTING.md)) | `python -m pytest -q tests` |

## Offline pipeline (`run_all.sh`)
`src/build_data.py` (merge, dedupe, group split, decontaminate) -> `src/clean.py` (label-noise audit, training rows only) -> `src/train.py` (fit, out-of-fold stacking) -> `src/report.py` (metrics, CIs, figures, thresholds) -> `src/obf_eval.py`, `src/eval_blind.py`, `src/needle.py` (robustness, blind set, long-document red-team).

## Failure modes and what happens
| Situation | Behaviour |
|---|---|
| Input over `PIF_MAX_CHARS` (default 200,000) | HTTP 413, nothing scored |
| Too many segments to scan | flagged for review (fail-safe), `truncated: true` |
| Transformer missing, torch missing or worker timeout | falls back to CPU mode and prints `transformer disabled: ...` |
| Gateway has no upstream LLM configured | HTTP 503 with setup hint |
| Upstream LLM output leaks canary / prompt | output withheld |

## Design decisions
- **Classical ML over a transformer by default:** trains in minutes on CPU, answers in milliseconds, explainable. The fine-tuned DistilRoBERTa was measured (README) and ships as an opt-in blend.
- **Thresholds chosen on validation only;** test, benchmarks and blind set are evaluated, never tuned on.
- **Transformer in a subprocess:** torch and LightGBM in one process deadlocked on macOS (two OpenMP runtimes).
- **Rules give reasons, the model decides:** removing rule features does not change F1 (0.893 vs 0.891), so they exist for explanations.
