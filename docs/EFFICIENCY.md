# Efficiency

## Measured latency
| Setting | p50 | p95 | p99 | Source |
|---|---|---|---|---|
| Single request, end to end, 2-core CPU | 3.8 ms | 50.1 ms | 65.4 ms | [`reports/summary.json`](../reports/summary.json) |
| `Firewall.scan`, 300 test-split prompts, Apple Silicon Mac, CPU mode, current code with segment scan (18 Dec 2026) | 1.2 ms | 55.1 ms | 73.0 ms | measured in-process; median prompt 104 chars, longest 6,000 |
| `/api/scan` over HTTP, 30 demo prompts, blend mode with transformer (17 Dec 2026) | 10.7 ms | 18.6 ms | - | README, "Enabling the transformer blend" |
| Worst case: one 200,000-character input | 2.3 s | | | `src/needle.py` red-team |

Short prompts are scored in one pass. The p95 tail comes from long inputs, which are scored in windows and then sentence segments.

## Why it is cheap
- **CPU only, no GPU, no network call:** the deployed model is one 5.3 MB file (`models/firewall_hf.joblib`).
- **Training** of the full pipeline takes about 35 minutes on 2 CPU cores (`./run_all.sh`).
- **Long inputs** are split into overlapping windows and scored as one batch, then sentence segments as a second batch (`app/firewall.py`). Every window is scanned; there is no cap that would skip the tail.
- **Input size cap:** `PIF_MAX_CHARS` (default 200,000) returns HTTP 413 before any work is done.
- **Warm-up:** the server scores one string at start-up so the first real request does not pay the cache cost (`app/server.py`).
- **Optional transformer** (~330 MB) runs in a separate process and only when `PIF_USE_TRANSFORMER=1`; the default path never loads torch.

## Known limits
- Long documents cost more: latency grows with input length (2.3 s at 200,000 characters).
- Per-client probing counters live in memory, per server process (capped at 10,000 clients).
