# Testing

```bash
bash scripts/restore_dataset.sh      # needed by tests/test_data.py
python -m pytest -q tests            # 43 passed in 16.40 s with torch installed
```
Full output of the last local run: [`test-results.txt`](../test-results.txt).
**CI** ([`.github/workflows/tests.yml`](../.github/workflows/tests.yml)) runs the suite on every push and pull request: Ubuntu, Python 3.11, no torch. First run: 41 passed, 1 skipped (the transformer test module, which needs torch) in 24.7 s.

## Suite map (43 tests)
| File | Tests | What it proves |
|---|---|---|
| `test_core.py` | 9 | normaliser decodes base64 / spaced / zero-width / homoglyph / ROT13; rules fire and stay quiet on benign text; output guard; spotlighting; end-to-end decisions; blend wiring |
| `test_data.py` | 5 | **leakage gates**: no exact text shared between train and any eval split; group-disjoint val/test; sealed benchmarks intact and never trained on; labels valid |
| `test_hardening.py` | 5 | hidden attack in a long document is caught; long benign document allowed; tail of very long input scanned; probing alert; quarantine |
| `test_usability.py` | 7 | Guard blocks attacks, passes benign, catches canary leak, drops poisoned documents; monitor mode; API key + size limit + stats; CLI exit codes |
| `test_pentest.py` | 5 | planner, evidence-gated verifier, transport errors, full demo with remediation, remote target refused |
| `test_redteam.py` | 4 | probes are harmless proof-token probes; unprotected bot vulnerable, protected bot not; remote target refused; report has fixes |
| `test_assess_api.py` | 3 | dashboard assessment finds and verifies fixes; demo bots differ; safety rules (non-local refused, cloud metadata refused) |
| `test_gateway.py` | 2 | OpenAI-compatible gateway end to end with a mock upstream; 503 without upstream |
| `test_security_headers.py` | 1 | security headers on the page, the API and error responses; invalid input is not echoed back |
| `test_transformer_isolation.py` | 2 | subprocess scorer matches in-process scores, torch never enters the main process; transformer off by default |

## Model evaluation (separate from unit tests)
Model quality is measured by `./run_all.sh`, not by pytest: group-split test set with bootstrap CIs, three sealed public benchmarks, held-out attack families and languages, unseen obfuscated payloads, an md5-frozen blind set scored once, and a long-document red-team. Results: [`reports/RESULTS.md`](../reports/RESULTS.md).

## Checked by hand in a browser (CPU mode)
- 17 Dec 2026: all 17 demo chips, Protected chat, Assess a target (vulnerable bot CRITICAL with 9 confirmed findings, protected bot NONE CONFIRMED, non-local URL refused), Benchmarks.
- 18 Dec 2026, after adding the security headers: first chip BLOCK 0.999; long-report chip FLAG 0.295 with the suspicious-sentence box; Hamlet chip ALLOW 0.000; Protected chat blocked the attack (0.9992); vulnerable bot CRITICAL (9 confirmed, 1 suspected), protected bot NONE CONFIRMED; Benchmarks incl. the red-team table. Browser console empty: no CSP or JavaScript errors.

## Not covered
- The gateway is tested against a mock server, not a live Ollama / Gemini / OpenAI endpoint.
- Docker files were never built.
- No automated accessibility or browser (E2E) tests for the dashboard.
- No test asserts minimum model metrics; a retrain that lowered F1 would still pass pytest.
