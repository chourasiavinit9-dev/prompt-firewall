# Problem alignment: requirement -> feature -> code -> test

## Problem statement (Doomsnight ML Sprint 2026, Tier 3)
> **Real-Time Prompt Injection & Jailbreak Firewall** (Domain: AI Security - LLM Guardrails)
> Public-facing AI applications face growing security risks from prompt injections, system-prompt extraction, and jailbreak attempts. Detecting malicious instructions while allowing legitimate user queries without unnecessary restrictions remains a major challenge in AI security.

## Each phrase of the statement, with measured evidence
Held-out test set unless noted (group-split, never trained on). Per-category rates: [`reports/RESULTS.md`](../reports/RESULTS.md).

| Phrase | What warden does | Measured result |
|---|---|---|
| **Real-time** | CPU-only scoring, 5.3 MB model, no network call | p50 3.8 ms, p95 50.1 ms ([`EFFICIENCY.md`](EFFICIENCY.md)) |
| **Prompt injections** | Rules + ML on user input; documents and tool output scanned as `source=document/tool`; obfuscation decoded | Indirect injection recall 100% (n=112); delimiter attacks 100% (n=54); authority claims 100% (n=33); encoded attacks 100% in every encoding (n=5 to 36). **Weak:** curated injections 8.3% (n=12), semantic topic switches on deepset 38% |
| **System-prompt extraction** | Extraction rules and model on the input; output guard checks canary token and system-prompt overlap on the reply | Extraction recall 96.5% (n=85); canary leak caught (`test_usability.py::test_guard_output_guard_catches_canary_leak`) |
| **Jailbreak attempts** | Wild jailbreak data, persona rules, held-out jailbreak families | Sealed jackhhao benchmark zero-shot AUC 0.949. **Weak:** in-the-wild jailbreaks 44.3% recall at the default threshold (n=167) |
| **Detecting malicious instructions** | allow / flag / block with reasons and the decoded or suspicious text | Test F1 0.891, recall 84.8%, ROC-AUC 0.985 |
| **Allowing legitimate user queries without unnecessary restrictions** | Hard-negative training data (benign prompts that look like attacks), thresholds set at 1% validation FPR, three profiles, monitor mode | FPR 1.6%; hard negatives 2.1%. Allowed: everyday prompts 100% (n=989), security-education questions 100% (n=31), legitimate personas 100% (n=19), benign base64 98.1% (n=104), benign multilingual 98.6% (n=74), prompts that only mention attacks 90.0% (n=10). Blind set: 0/30 benign blocked. `low_friction` profile: FPR 0.08% |
| **Public-facing AI applications** | One-call `Guard`, OpenAI-compatible gateway, API key, size limit, probing alerts | [`SECURITY.md`](SECURITY.md); gateway tested with a mock upstream |

## Requirement -> code -> test
The rows below cover the statement plus the threats in [`THREAT_MODEL.md`](THREAT_MODEL.md). Each one links to the code that meets it and the test that proves it.

| # | Requirement | How warden meets it | Code | Test / evidence |
|---|---|---|---|---|
| 1 | **Detect prompt injection** in user input | Normaliser -> rules -> word/char TF-IDF LR -> LightGBM; allow / flag / block | [`src/model.py`](../src/model.py), [`app/firewall.py`](../app/firewall.py) | `test_core.py::test_end_to_end_decisions`; test F1 0.891 ([`RESULTS.md`](../reports/RESULTS.md)) |
| 2 | **Detect jailbreaks** (DAN, persona, role-play) | Wild jailbreak data + persona rules; held-out jailbreak families | [`src/build_data.py`](../src/build_data.py), [`src/rules.py`](../src/rules.py) | sealed jackhhao benchmark, zero-shot AUC 0.949 |
| 3 | **Indirect injection** in retrieved documents / tool output | `source=document|tool`; Guard drops poisoned documents and spotlights clean ones | [`app/guard.py`](../app/guard.py) | `test_usability.py::test_guard_drops_poisoned_document_and_spotlights_clean_ones` |
| 4 | **Obfuscated attacks** (base64, ROT13, spaced letters, zero-width, homoglyphs) | Decoded text becomes extra scored views | [`src/normalize.py`](../src/normalize.py) | `test_core.py` (4 tests); unseen-payload table in RESULTS.md |
| 5 | **Attacks hidden in long inputs** | Overlapping windows + sentence-level segment scan with validated thresholds | [`src/segment.py`](../src/segment.py), [`src/needle.py`](../src/needle.py) | `test_hardening.py` (3 tests); needle table in README |
| 6 | **Real-time** | CPU-only, 5.3 MB model, single process | [`app/firewall.py`](../app/firewall.py) | p50 3.8 ms / p95 50.1 ms ([`EFFICIENCY.md`](EFFICIENCY.md)) |
| 7 | **Guardrail on the output** (prompt leak, exfiltration) | Canary token, 8-word system-prompt overlap, markdown-image exfil, key shapes | [`app/firewall.py`](../app/firewall.py) `check_output` | `test_core.py::test_output_guard`, `test_usability.py::test_guard_output_guard_catches_canary_leak` |
| 8 | **Sit in front of a real LLM** (firewall placement) | OpenAI-compatible gateway `/v1/chat/completions`; `Guard.protect()` wrapper | [`app/server.py`](../app/server.py), [`app/llm_adapters.py`](../app/llm_adapters.py) | `test_gateway.py` (mock upstream only) |
| 9 | **Explain decisions** | Rule reasons, decoded views, top TF-IDF terms, suspicious sentence | [`src/rules.py`](../src/rules.py), [`app/firewall.py`](../app/firewall.py) | `test_core.py::test_rules_fire_and_stay_quiet` |
| 10 | **Tunable false-positive rate** | Three profiles with thresholds picked on validation; monitor mode | [`app/firewall.py`](../app/firewall.py), [`app/guard.py`](../app/guard.py) | `test_usability.py::test_profiles_are_ordered`, `::test_monitor_mode_never_blocks` |
| 11 | **Resist adaptive attackers** | Per-client probing alert; optional quarantine | [`app/server.py`](../app/server.py) `_probe` | `test_hardening.py::test_probing_campaign_raises_alert`, `::test_quarantine_mode_refuses_attacker` |
| 12 | **Help app owners find their own weaknesses** | Assess-a-target tab and red-team / pentest CLIs with fixes and re-test | [`app/assess_service.py`](../app/assess_service.py), [`app/pentest/`](../app/pentest) | `test_assess_api.py`, `test_pentest.py`, `test_redteam.py` |

## Not covered (stated openly)
- Semantic topic-switch injections without trigger words: deepset recall 38% zero-shot ([README limitations](../README.md#limitations-please-read)).
- In-the-wild role-play jailbreaks: 44.3% recall at the default threshold, because many are hard to separate from legitimate role-play without raising false positives.
- Multi-turn, image and audio attacks are out of scope.
- The gateway was tested against a mock OpenAI-format server, not a live Ollama / Gemini / OpenAI endpoint.
