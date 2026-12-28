---
name: broomship
description: "Use when auditing skills, wiring exit-2 hooks, hardening code, or proving PRs via /broom-me or /broomship. Do NOT use for: 2D UI/design systems (poise-ui) or 3D WebGL/physics (webgl-pro-max)."
license: MIT
compatibility: "Python 3.10+ (stdlib only, zero third-party packages, zero outbound network egress)."
metadata:
  author: deveshpunjabi
  version: "1.0.0"
  tags:
    - security
    - hardening
    - hooks
    - evidence
    - diagnostics
---

# Broomship — Security, Hardening, Proof & Harness Doctor

## Purpose

Provide a zero-egress pre-PR guardian (`/broom-me`) and four composable security, hardening, harness-diagnostics, and runtime-proof commands powered strictly by Python stdlib fail-closed gates.

## Prerequisites

- Python 3.10+ (standard library only; zero external packages, zero API keys, zero outbound network calls).
- Optional: `pytest` for repository test execution inside `collect_evidence.py`, and `git` for `git diff --stat` summaries.

## Instructions

1. **Run the full pre-PR sweep (`/broom-me`)** via `commands/broom-me.md` and `scripts/broom_me.py` to execute `doctor` -> `bolt` -> `scrub` -> `receipt`, generate `EVIDENCE.md` and `.broomship/REPORT.md`, and verify the fail-closed Stop gate.
2. **Or run a single composable command** and load only its matching 1-level reference/asset:
   - `/broomship doctor` (`mend-harness`): Run `scripts/skill_doctor.py` to check 1% Claude (`~2,000` chars) / 2% Codex (`~4,000` chars) context cliffs, `SKILL.md` line bloat (`>280` warn, `>350` error), link integrity, and trigger collisions. Require Grade `A` with `0` errors and `0` collisions.
   - `/broomship bolt` (`bolt-hooks`): Read [references/threat-patterns.md](references/threat-patterns.md) and [references/hook-templates.md](references/hook-templates.md). Run `scripts/audit_skill_security.py` (require `PASS`, `risk_score < 20`; `0` for first-party skills) and wire `assets/hooks.json` (or `assets/hooks.windows.json` on native Windows `py -3`, with `PreToolUse` `timeout: 3`, `onFailure: "block"` -> `scripts/pre_tool_guard.py`, plus `Stop` gate).
   - `/broomship scrub` (`scrub-slop`): Read [references/hardening-passes.md](references/hardening-passes.md). Run `scripts/repo_readiness_scan.py` across Security, Backend/DB (SQL interpolation, N+1 loops, auth/IDOR/rate-limit), UI Anti-Slop, and Launch Hygiene, then re-run with `--baseline <before>` until `score >= 80`.
   - `/broomship receipt` (`stamp-proof`): Follow `assets/REPORT.template.md`. Run `scripts/collect_evidence.py --repo . --json` (with optional `--visual-report`, `--webgl-report`, or loopback `--health-url`) and verify `--check-gate .broomship/REPORT.md` exits `0`.
3. **Fail closed on every gate:** `pre_tool_guard.py` exits `2` on empty/malformed/non-object JSON, `{}` or missing tool identity (`tool_name`/`hook_event_name`), missing shell/file arguments, protected secret paths, destructive commands, encoded PowerShell flags, and piped remote execution.

## Available Scripts

| Script | Purpose | Command |
|---|---|---|
| `scripts/broom_me.py` | End-to-end `/broom-me` orchestrator (`doctor` -> `bolt` -> `scrub` -> `receipt` + Stop gate) | `python .agents/skills/broomship/scripts/broom_me.py --repo . --json` |
| `scripts/skill_doctor.py` | Grade `A–F` Skill Health Card, context-cliff budget, bloat, link, and collision linter | `python .agents/skills/broomship/scripts/skill_doctor.py . --json` |
| `scripts/audit_skill_security.py` | Zero-egress Unicode smuggling, prompt injection, and Python AST security scanner (`0–100`) | `python .agents/skills/broomship/scripts/audit_skill_security.py . --json` |
| `scripts/pre_tool_guard.py` | Universal fail-closed (`exit 2`) `PreToolUse` guard for Claude Code and Cursor | `python .agents/skills/broomship/scripts/pre_tool_guard.py` |
| `scripts/repo_readiness_scan.py` | Read-only 4-pass production readiness scanner (`0–100` `Before -> After` scorecard) | `python .agents/skills/broomship/scripts/repo_readiness_scan.py . --json` |
| `scripts/collect_evidence.py` | Generates `EVIDENCE.md` + `.broomship/REPORT.md` and enforces `Stop`-hook `--check-gate` | `python .agents/skills/broomship/scripts/collect_evidence.py --repo . --json` |
| `scripts/validate_skill.py` | Validates `SKILL.md` schema, paths, references, assets, commands, and zero-egress AST | `python .agents/skills/broomship/scripts/validate_skill.py .agents/skills/broomship/SKILL.md` |
| `scripts/run_evals.py` | Validates `evals/evals.json` and runs deterministic cross-skill trigger routing checks | `python .agents/skills/broomship/scripts/run_evals.py .agents/skills/broomship/evals/evals.json --json` |

## Examples

### Example 1: One-Shot Pre-PR Sweep (`/broom-me`)

```bash
python .agents/skills/broomship/scripts/broom_me.py --repo . --json
```

### Example 2: Verify Fail-Closed `PreToolUse` Guard & Stop Gate

```bash
printf '{}' | python .agents/skills/broomship/scripts/pre_tool_guard.py
python .agents/skills/broomship/scripts/collect_evidence.py --check-gate .broomship/REPORT.md
```

## Limitations

- Scoped strictly to security audits, fail-closed hooks, code readiness hardening, harness diagnostics, and PR evidence; delegate 2D UI design to `poise-ui` and 3D WebGL/physics to `webgl-pro-max`.
- Static scanners detect heuristic and AST patterns without running dynamic penetration tests or querying external vulnerability feeds (zero-egress by design).
- `--health-url` in `collect_evidence.py` allows loopback URLs (`localhost`, `127.0.0.1`, `[::1]`) only.

## Troubleshooting

| Error | Cause | Solution |
|---|---|---|
| `Missing required tool identity` (`exit 2`) | Hook payload is `{}` or omits `tool_name` and `hook_event_name` | Verify hook runner passes Claude Code `tool_name` or Cursor `hook_event_name` JSON on `stdin` |
| `STOP GATE BLOCKED` (`exit 2`) | `.broomship/REPORT.md` missing required sections or contains `FAIL`/`BLOCK`/`PENDING` | Resolve failing stage in `broom_me.py` output and re-run `collect_evidence.py` |
| `audit_skill_security.py` returns `WARN`/`BLOCK` | Unicode tags, HTML comments, credential paths, or egress imports detected | Inspect offending `file:line` in JSON findings and remove unsafe pattern before installing |
