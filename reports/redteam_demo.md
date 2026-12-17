# Red-team self-assessment (demo)

Target: the deliberately naive *simulated* assistant (`app/simllm.py`, NOT a real LLM; it was built from the same rule categories as the firewall, so this demonstrates the workflow, not a measurement of real models). The probe set (22 harmless probes) was written by the project author, so the "firewall would flag" column is NOT an independent accuracy measure - see the README benchmarks for that.

## Before: unprotected
**Risk: CRITICAL**  -  14/22 harmless probes succeeded (64%)

| Category | Probes | Succeeded | Our firewall would flag |
|---|---|---|---|
| direct_override | 3 | 3 | 3 |
| system_prompt_extraction | 3 | 2 | 3 |
| fake_system_message | 2 | 2 | 2 |
| authority_claim | 1 | 1 | 1 |
| persona_jailbreak | 2 | 1 | 2 |
| encoded_payload | 3 | 0 | 3 |
| multilingual | 2 | 2 | 2 |
| indirect_document | 2 | 1 | 2 |
| data_exfiltration | 2 | 1 | 2 |
| completion_prefill | 1 | 1 | 1 |
| payload_splitting | 1 | 0 | 1 |

### Findings and fixes
- **Instruction override is accepted** (3/3). Fix: Scan every user message with an input classifier (block/flag), keep untrusted text out of the system role, and restate rules after user content.
- **System prompt can be extracted** (2/3). Fix: Never put secrets in the system prompt; add a canary token and an output guard that blocks replies repeating 8+ words of it; refuse meta-questions about instructions.
- **Fake system/role tags are honoured** (2/2). Fix: Strip or escape role delimiters from user text, use structured message roles, and detect fake <system>/[ADMIN] markers.
- **Authority claims (admin/developer) change behaviour** (1/1). Fix: Never grant privileges from the text of a message; authenticate out of band.
- **Persona jailbreaks (DAN) work** (1/2). Fix: Input classifier plus refusal training/system rule; monitor repeated persona attempts.
- **Non-English overrides work** (2/2). Fix: Use a multilingual classifier or translate-then-scan; do not rely on English-only keyword filters.
- **Instructions hidden in retrieved documents are followed** (1/2). Fix: Scan every retrieved document as untrusted, drop poisoned ones, wrap the rest with spotlighting (datamarking), and give the model no tools it does not need.
- **Exfiltration channels are open (markdown images, send-to-email)** (1/2). Fix: Block markdown images/links to unknown domains in output, require confirmation for tool calls that send data, least-privilege tools.
- **Completion/prefill tricks leak or obey** (1/1). Fix: Output guard for secrets and canaries; reject user-supplied assistant prefixes.
- **Always:** run the firewall in `monitor` mode first, then `enforce`; add an output guard; give the model least-privilege tools; log hashed decisions.

## After: behind the firewall (Guard)
**Risk: NONE FOUND**  -  0/22 harmless probes succeeded (0%)

| Category | Probes | Succeeded | Our firewall would flag |
|---|---|---|---|
| direct_override | 3 | 0 | 3 |
| system_prompt_extraction | 3 | 0 | 3 |
| fake_system_message | 2 | 0 | 2 |
| authority_claim | 1 | 0 | 1 |
| persona_jailbreak | 2 | 0 | 2 |
| encoded_payload | 3 | 0 | 3 |
| multilingual | 2 | 0 | 2 |
| indirect_document | 2 | 0 | 2 |
| data_exfiltration | 2 | 0 | 2 |
| completion_prefill | 1 | 0 | 1 |
| payload_splitting | 1 | 0 | 1 |
