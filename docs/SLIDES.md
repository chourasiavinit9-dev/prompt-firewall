# Slide outline (9 slides, 8 minutes including the live demo)

Figures are in `docs/`. Keep text minimal; say the numbers aloud.

| # | Slide | Content | Time |
|---|---|---|---|
| 1 | **Title + problem** | "Prompt Firewall: real-time injection and jailbreak defence for LLM apps." One line: attackers instruct, hide payloads (base64, hidden text in documents), and extract prompts; false blocks kill the product. | 0:45 |
| 2 | **Architecture** | The 6-layer diagram from the README: normaliser, rules, ML stack, windowing, output guard, spotlighting. | 0:45 |
| 3 | **LIVE DEMO** (switch to the app) | Order in `PITCH.md`: override, base64, benign base64, spaced letters, German and Hindi, poisoned email as a document, two benign hard negatives, profile dropdown, protected chat firewall off then on. | 2:30 |
| 4 | **Data engineering** | `fig6_data.png`. 32,751 prompts; decontamination removed 339 rows; label-noise audit flagged 70 wild prompts; group-aware splits; held-out OOD families and languages; automated leakage audit. | 1:00 |
| 5 | **Results** | `fig1_models.png` + `fig2_external.png`. Test F1 0.891, recall 84.8%, FPR 1.6%, AUC 0.985; sealed benchmarks zero-shot AUC 0.884 / 0.949 / 0.939; 3.8 ms median latency. | 1:00 |
| 6 | **Robustness** | Obfuscation on unseen payloads (base64 recall 87.5% vs 71.9% without the normaliser; benign spaced text allowed 97% vs 53%); OOD recall 70.3% at 100% precision; blind set 25/30 attacks, 0/30 false alarms (n=60, wide error bars). | 0:45 |
| 7 | **Honest limits** | Deepset-style topic-switch attacks: recall 38% zero-shot. Wild role-play jailbreaks: about 44%. Precision at 1% attack prevalence: 35% at the default threshold, 88% at the strict one. Stack vs word-LR gain is not statistically established. Simulated assistant in the demo. | 0:45 |
| 8 | **Transformer experiment + audit** | DistilRoBERTa blend: better ranking (deepset AUC 0.88 -> 0.94), small F1 gain at fixed FPR, heavier; kept CPU-only. We fixed a leakage issue found in an independent audit and re-ran everything. | 0:30 |
| 9 | **Use it + next steps** | `Guard` wrapper, CLI, three profiles, monitor mode, API key, hashed audit log. Next: cross-source near-duplicate grouping, natural multilingual data, multi-turn attacks. | 0:30 |

Speaker notes: lead with the live demo's hard negatives, not the attacks. Judges remember a firewall that did not block "What is prompt injection?".
