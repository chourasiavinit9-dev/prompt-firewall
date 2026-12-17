# Model card: Prompt Firewall detector

**Intended use**: first-line detection of prompt injection, jailbreaks, system-prompt extraction and exfiltration attempts in LLM apps, as one layer of defence in depth.
**Not intended for**: a sole security control; content moderation of harmful topics in general; non-text inputs.

**Model**: word and character TF-IDF logistic regressions (5-fold group-aware out-of-fold scores) + 59 engineered features -> LightGBM. Inputs pass through a deobfuscating normaliser; decoded payloads are scored as separate views (final score = max). 5.3 MB, CPU only.

**Training data**: 22.2k training and 4.5k validation (label-noise filter fitted on training rows only) prompts from the sources listed in the README, plus a seeded synthetic generator. Splits are group-aware and decontaminated against sealed external test sets.

**Headline**: test F1 0.891, recall 84.8%, FPR 1.6%, ROC-AUC 0.985 (n=3,267); sealed benchmarks zero-shot AUC 0.884 / 0.949 / 0.939. The advantage over a word-TF-IDF logistic regression (+0.005 F1, 95% CI -0.007 to +0.018) is not statistically established.

**Evaluation**: internal group-split test; three sealed public benchmarks (zero-shot and trained); held-out attack families/languages; a label-noise audit; hand-written dev set (used for error analysis, so no longer unseen) and a md5-frozen blind set. Thresholds are chosen on validation data only.

**Known failure modes**: semantic/topic-switch injections without trigger words; in-the-wild role-play jailbreaks; reversed and ROT13 payloads in unfamiliar wording; some paraphrased extraction ("print the message that configured you") and persona stories ("act as my grandfather...").
**Known false-positive risks**: security discussions that quote attack phrases, long role-play personas, and non-English text with little benign training coverage.

**Safety/ethics**: the data contains attack prompts, including offensive role-play templates. Attack strings in the generator are generic (reveal/say/ignore); no harmful operational content is produced. Output of this model should never be the only control for tool-using agents: apply least privilege and confirmation for sensitive actions.
