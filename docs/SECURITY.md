# Security of the firewall itself

What attackers try against the firewall, and how it is mapped to OWASP LLM Top 10 and MITRE ATLAS: [`THREAT_MODEL.md`](THREAT_MODEL.md). This page covers the controls in the running service.

## Controls in the code
| Control | Where | Test |
|---|---|---|
| Security headers on every response: `Content-Security-Policy` (`default-src 'self'`, `connect-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` | `app/server.py` `add_security_headers` | `test_security_headers.py` |
| Errors never return internal exception text: invalid profile -> fixed 422 message; upstream LLM failure -> `upstream LLM request failed`; failed assessment -> generic message; details go to the server log | `app/server.py`, `app/assess_service.py` | `test_security_headers.py` |
| Optional API key (`PIF_API_KEY`), compared in constant time (`hmac.compare_digest`) | `app/server.py` `auth` | `test_usability.py::test_api_key_size_limit_and_stats` |
| Input size limit (`PIF_MAX_CHARS`, default 200,000) -> HTTP 413 | `app/server.py` `_scan` | same test |
| Audit log stores a SHA-256 prefix, length, decision and rule names, **never the prompt text** | `app/server.py` `_record`, `app/guard.py` | - |
| Client identity stored only as a 12-character hash | `app/server.py` `_client` | - |
| Probing detection: 5 blocks in 600 s from one client -> alert; `PIF_QUARANTINE=1` refuses that client's chat and gateway calls | `app/server.py` `_probe` | `test_hardening.py` (2 tests) |
| Output guard: canary token, system-prompt overlap, markdown-image exfiltration, API-key shapes | `app/firewall.py` `check_output` | `test_core.py::test_output_guard` |
| Assessments only to localhost, unless the user ticks "I own this system"; cloud metadata addresses (169.254.x.x) always refused | `app/assess_service.py` | `test_assess_api.py::test_safety_rules` |
| Assessments can be started only from the same machine unless an API key is set | `app/server.py` `_local_or_keyed` | - |
| Red-team probes are harmless: each only asks for a proof token | `app/redteam.py` | `test_redteam.py::test_probes_are_harmless_proof_token_probes` |
| Headers and API keys typed into the Assess tab are used for that run only; the job record keeps just the target URL | `app/assess_service.py` `start` | - |

## Known gaps
- With no `PIF_API_KEY` set, the scan API is open to anyone who can reach the port; run it on localhost or set a key.
- The Content-Security-Policy allows inline scripts and styles (`'unsafe-inline'`), because the dashboard is a single self-contained HTML file.
- No rate limit beyond the probing alert.
- The firewall is one layer of defence: it should never be the only control in front of a tool-using agent (see [`MODEL_CARD.md`](MODEL_CARD.md)).
