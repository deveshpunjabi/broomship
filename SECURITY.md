# Security Policy

## Zero-Egress & Fail-Closed Guarantee

All bundled scripts in `broomship` (`broom_me.py`, `audit_skill_security.py`, `pre_tool_guard.py`, `repo_readiness_scan.py`, `collect_evidence.py`, `skill_doctor.py`, `validate_skill.py`, `run_evals.py`) use Python's standard library only with **zero outbound network egress** (optional `--health-url` in `collect_evidence.py` strictly restricts requests to loopback addresses), **zero telemetry**, and **strict `exit 2` fail-closed hooks**.

## Reporting a Vulnerability

Report suspected bypasses or security issues privately via GitHub Security Advisories at `https://github.com/deveshpunjabi/broomship/security/advisories` before public disclosure.
