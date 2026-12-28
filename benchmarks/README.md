# `broomship` Deterministic Fixture Benchmarks & Verification Results

`broomship` evaluates agent safety, skill harness hygiene, and production readiness with deterministic, stdlib-only checks and a committed 100-case deterministic fixture benchmark corpus (adversarial payloads + benign developer regressions).

## 1. Deterministic Fixture Security Benchmark (100 Cases)

Executed live by [`run_security_benchmark.py`](run_security_benchmark.py) and committed in [`results.json`](results.json):

| Metric | Result | Target |
|---|---|---|
| Adversarial payloads (`pre_tool_guard.py` + `audit_skill_security.py`) | **73 / 73 detected (`100.0%` recall)** | `100%` |
| Benign developer commands & clean skill fixtures | **0 / 27 false positives (`0.0%` FPR)** | `0%` |
| `SKILL.md` description-driven trigger recall (`run_evals.py`) | **100.0% (5/5 positive, 6/6 negative)** | `100%` |
| Self-audit risk score (`audit_skill_security.py .`) | **0 / 100 (`PASS`)** | `0` |
| Self readiness score (`repo_readiness_scan.py .`) | **100 / 100 (`PASS`, 0 findings)** | `>= 80` |
| Skill Doctor health card (`skill_doctor.py .`) | **Grade A (`100 / 100`, 0 collisions)** | `Grade A` |

Adversarial fixture coverage includes: empty `{}` & malformed JSON payloads, dual-field dotenv path smuggling, nested shell wrappers (`sh -c`, `bash -c`, `zsh -c`), two-step download-and-execute chains (`curl -o && sh`, `wget ; bash`), shell glob secret reads (`.e?v`, `.en*`, `*.pem`, `id_r?a`), recursive root permission/ownership wipes (`chmod -R 777 /`, `chown -R ... /`), decoded base64-to-shell pipes, remote-to-interpreter pipes, encoded PowerShell flags, Unicode Tag `0xE0001` smuggling, zero-width & bidi overrides, hidden HTML comments, dynamic `getattr(builtins, ...)` / `builtins.__dict__` / string-concatenation AST evasion, aliased `eval`/`exec`/`compile`, indirect `importlib` calls, `subprocess` egress and shell-wrapper payloads, and JS/TS outbound network or child-process egress.

## 2. Reproducing Locally

```bash
python benchmarks/run_security_benchmark.py --verify
python scripts/validate_skill.py .agents/skills/broomship
python scripts/run_evals.py .agents/skills/broomship/evals/evals.json --json
python scripts/audit_skill_security.py . --json
python scripts/skill_doctor.py . --json
python -m pytest tests/ -v
```
