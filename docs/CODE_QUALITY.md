# Code quality

Measured on 18 Dec 2026 (after removing unused imports) over the tracked Python in `app/` and `src/` (tests excluded).

| Measure | Value | How it was measured |
|---|---|---|
| Source files | 35 | `git ls-files 'app/*.py' 'app/**/*.py' 'src/*.py'` |
| Lines of source | 2,484 | `wc -l` on those files |
| Largest file | `src/synth.py`, 418 lines (data generator); runtime largest is `app/server.py`, 225 | `wc -l` |
| Functions | 137, median 7 lines | Python `ast` |
| Functions over 25 lines | 4 (over 60: 1) | Python `ast` |
| Longest function | `src/synth.py` `gen`, 135 lines (seeded template generator) | Python `ast` |
| Lint findings, core error rules | 1: an unused variable in `src/synth.py` (left so the seeded dataset stays byte-identical); 16 unused imports were removed | `ruff check --isolated --select E9,F app src tests` |
| Tests | 43 passing locally; CI on every push | [`TESTING.md`](TESTING.md) |

## Structure
- **Offline vs runtime split:** `src/` builds data and trains; `app/` serves. The runtime imports only the model, rules, normaliser and segment modules from `src/`.
- **One purpose per module:** each file opens with a docstring saying what it owns and how to run it (31 of 35 files; the exceptions are two `__init__.py`, `app/pentest/report.py` and `src/evaluate.py`).
- **Attack assessment as a pipeline:** planner -> executor -> verifier -> remediation -> report, one small file each in `app/pentest/` (13-38 lines).
- **Configuration in one place:** thresholds and profiles live in `models/config_*.json`, written by `src/report.py`; server settings are `PIF_*` environment variables read at the top of `app/server.py`.
- **Reproducibility:** seeded generator and splits, `run_all.sh` rebuilds everything, the blind set is md5-checked before scoring.

## Known gaps
- No linter or formatter is enforced in CI (ruff was run by hand).
- No type checking (few type hints).
- `src/synth.py` `gen` (135 lines) should be split per attack family; it was left as is so the seeded dataset stays byte-identical.
