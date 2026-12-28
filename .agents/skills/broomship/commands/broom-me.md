# `/broom-me` — Full Pre-PR Sweep Orchestrator

Run all four `broomship` gates sequentially against the target repository (`doctor` -> `bolt` -> `scrub` -> `receipt`), write `.broomship/REPORT.md` and `EVIDENCE.md`, and fail closed if any blocking gate fails.

## Execution

```bash
python .agents/skills/broomship/scripts/broom_me.py --repo . --json
```

Optional flags:
- `--test-cmd "<command>"` — explicit test command (defaults to `python -m pytest -q` when `tests/` exists)
- `--threshold <int>` — minimum readiness score for `scrub` (default `80`)
- `--baseline <int>` — previous readiness score for `Before -> After` delta tracking
- `--visual-report <path>` / `--webgl-report <path>` — attach `poise-ui` or `webgl-pro-max` JSON reports
- `--health-url <loopback-url>` — verify a local dev server (`127.0.0.1` or `localhost` only)

## Stage Sequence

1. **Doctor (`mend-harness`)**: Runs `scripts/skill_doctor.py` when skill directories exist; fails closed on bloat or trigger collisions.
2. **Bolt (`bolt-hooks`)**: Runs `scripts/audit_skill_security.py` and self-checks `scripts/pre_tool_guard.py` fail-closed behavior (`exit 2` on malformed input and blocked payloads).
3. **Scrub (`scrub-slop`)**: Runs 4-pass `scripts/repo_readiness_scan.py` (`Security`, `Backend/DB`, `UI Anti-Slop`, `Launch Hygiene`).
4. **Receipt (`stamp-proof`)**: Runs `scripts/collect_evidence.py`, writes `EVIDENCE.md` and `.broomship/REPORT.md`, and verifies `--check-gate .broomship/REPORT.md` exits `0`.
