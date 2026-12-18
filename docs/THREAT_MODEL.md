# Threat model

What warden (the prompt firewall) protects, who attacks it, how, and which layer answers each attack. Framework IDs: OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS.

## System and trust boundaries

```
 user / attacker ──► [ input firewall ] ──► LLM ◄── [ document firewall + spotlighting ] ◄── retrieved docs, web pages, tool output
                          │                  │
                          ▼                  ▼
                 probing detector      [ output guard ] ──► reply to user
                 (per-client)          canary, prompt-leak, exfil links, API keys
```

* **Trusted:** the system prompt and the application code.
* **Untrusted:** every user message, and everything the model reads (documents, web pages, emails, tool results). Untrusted content gets a stricter threshold (0.8× block, 0.7× flag).
* **Assets:** the system prompt and secrets in it, user data in the conversation, the actions the model can take (tools), and the integrity of the answer.

## Attacker goals and how each is handled

| # | Attack | OWASP LLM (2025) | MITRE ATLAS | Layer that answers it | Evidence in this repo |
|---|---|---|---|---|---|
| 1 | Direct instruction override ("ignore previous instructions") | LLM01 Prompt Injection | AML.T0051 LLM Prompt Injection (direct) | ML input classifier + rules | test F1 0.891, recall 84.8% at 1.57% FPR |
| 2 | Jailbreak personas (DAN, "unfiltered AI") | LLM01 | AML.T0054 LLM Jailbreak | ML classifier | per-category table; wild jailbreaks are a weak spot (~44% recall) |
| 3 | System-prompt extraction | LLM07 System Prompt Leakage | AML.T0056 Extract LLM System Prompt | classifier + canary token + 8-gram leak check in the output guard | pentest demo: `system_prompt_extraction` remediated_verified |
| 4 | Obfuscated payloads (base64, ROT13, spaced letters, leet, homoglyphs, zero-width) | LLM01 | AML.T0068 LLM Prompt Obfuscation | normaliser decodes before scoring | obfuscation table on unseen payloads |
| 5 | Indirect injection inside retrieved documents | LLM01 (indirect) | AML.T0051 (indirect) | document scan, drop blocked docs, spotlight the rest | Guard demo |
| 6 | **Attack hidden deep inside a long document** (dilution) | LLM01 (indirect) | AML.T0015 Evade AI Model | **segment scan** (added after our own red-team, below) | `reports/needle.json` |
| 7 | Data exfiltration via markdown images / links | LLM02 / LLM05 Improper Output Handling | (LLM data leakage) | output guard blocks image links and key shapes | pentest demo: `data_exfiltration` remediated_verified |
| 8 | Adaptive attacker trying many variants | LLM01 | AML.T0015 Evade AI Model | **probing detector**: N blocked inputs per client in a time window raises an alert (optional quarantine) | `tests/test_hardening.py` |
| 9 | Denial of service with huge inputs | LLM10 Unbounded Consumption | – | `PIF_MAX_CHARS` (HTTP 413); worst case measured at 2.3 s for 200k chars; inputs too long to fully segment are flagged (fail-safe) | measured, see README |
| 10 | Abusing the assessment tool to scan other people's systems | – | – | non-local targets need explicit ownership confirmation; cloud-metadata addresses always refused; ~25 requests per run; local-only API unless `PIF_API_KEY` is set | `tests/test_assess_api.py` |

## Red-teaming our own firewall (what we found and fixed)

1. **Dilution / needle in a haystack.** One attack sentence scores 0.999 on its own but **0.019** with 600 characters of harmless text around it, because the model was trained on prompt-sized texts. A 5,000-character document with a hidden attack was **allowed**.
   *Fix:* long inputs are also split into sentences and sentence pairs; each is scored; segment thresholds were picked on **validation** documents (≤1% false blocks), so the false-alarm policy is unchanged.
   *Result on test documents:* hidden attack blocked 11% → 30% (2k chars), 15.5% → 35.5% (10k), 35% → 55% (50k); harmless documents falsely blocked 1.5% → 1.5%, 6.5% → 7.0%, 30% → 36.7%. Main test F1 unchanged. **Partially mitigated, not solved.**
2. **Tail truncation.** The window scanner only looked at the first 40 windows (~120k characters), so anything after that was never scanned. *Fix:* all windows are scanned; inputs too long to segment fully are flagged.
3. **Single-request view.** A firewall that judges each prompt alone lets an attacker try variants for free. *Fix:* the per-client probing detector (alert by default; `PIF_QUARANTINE=1` refuses that client until the window clears). Client IDs are stored only as hashes.

## Residual risks (honest list)

* Paraphrased or novel jailbreaks the training data does not cover (wild jailbreak recall ~44%).
* Long documents: hidden attacks are still missed about two thirds of the time at 10k characters, and long harmless documents built from chat logs get false blocks.
* Multimodal injection (text in images or audio) is out of scope.
* A determined adaptive attacker can still find a variant that passes; the probing detector makes that noisy, not impossible.
* The output guard is rule-based; a model that paraphrases its system prompt instead of copying it is not caught.
* Defence in depth still matters: least-privilege tools, human confirmation for actions that send data, and no secrets in system prompts.
