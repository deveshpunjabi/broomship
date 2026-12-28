---
description: Run the four-stage Broomship pre-PR sweep (doctor, bolt, scrub, receipt) and enforce the Stop verification gate.
---

# `/broom-me` — Full Pre-PR Sweep Orchestrator

Run all four `broomship` gates sequentially against the target repository (`doctor` -> `bolt` -> `scrub` -> `receipt`), write `.broomship/REPORT.md` and `EVIDENCE.md`, and fail closed if any blocking gate fails.

## Execution

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/.agents/skills/broomship/scripts/broom_me.py" --repo . --json
```

If invoking from a local clone without `CLAUDE_PLUGIN_ROOT` set:

```bash
python .agents/skills/broomship/scripts/broom_me.py --repo . --json
```

Optional flags:
- `--test-cmd "<command>"` — explicit test command (defaults to `python -m pytest -q` when `tests/` exists)
- `--threshold <int>` — minimum readiness score for `scrub` (default `80`)
- `--baseline <int>` — previous readiness score for `Before -> After` delta tracking
- `--visual-report <path>` / `--webgl-report <path>` — attach `poise-ui` or `webgl-pro-max` JSON reports
- `--health-url <loopback-url>` — verify a local dev server (`127.0.0.1` or `localhost` only)
