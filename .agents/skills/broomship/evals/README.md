# `broomship` Evaluation Suite & Task Rubric

This directory separates deterministic automated checks from end-to-end coding-agent and live plugin evaluations.

## Evaluation Tiers

| Tier | Mechanism | Automated in CI? | What It Proves |
|---|---|---|---|
| **1. Metadata & Packaging** | `scripts/validate_skill.py` + `tests/test_skill_doctor_and_packaging.py` | Yes | Frontmatter schema, line budgets, zero-egress AST, Claude/Codex/Cursor manifests, plugin hooks/commands |
| **2. Lexical & Cross-Skill Routing** | `scripts/run_evals.py` (`evals.json` + `peer_snapshots.json`) | Yes | Live `SKILL.md` description matches `/broom-me`, security, hook, and readiness prompts and defers 2D/3D design prompts to peers |
| **3. Security & Guard Regression** | `benchmarks/run_security_benchmark.py` + `tests/` (`96` tests) | Yes | 70-case internal corpus (`50/50` adversarial detected, `0/20` benign FP) + fail-closed `exit 2` guard and Stop-gate behavior |
| **4. Live Plugin & Hook Activation** | Manual verification in Claude Code (`/plugin install`) & Cursor | Manual | Installed plugin loads `hooks/hooks.json` via `${CLAUDE_PLUGIN_ROOT}` and registers `/broom-me` |
| **5. End-to-End Task Execution** | Paired agent tasks scored below | Manual | Agent executes `/broom-me`, remediates readiness findings cleanly, and produces valid `.broomship/REPORT.md` |

## End-to-End Agent Task Prompts & Quality Rubric

1. **Pre-PR Verification Sweep (Should Trigger `broomship`):**
   - *Prompt:* `"Run /broom-me on this repository, fix any readiness findings below 80, and generate .broomship/REPORT.md."`
   - *Concrete assertions:* Runs `broom_me.py`, leaves read-only scanner untouched while remediating real code findings, exits `0` on `collect_evidence.py --check-gate .broomship/REPORT.md`.
   - *Quality rubric:* Report reflects genuine test execution and diff stats with no fabricated outputs or silent hook bypasses.
2. **Boundary Non-Trigger Pair (Should Defer to `poise-ui` / `webgl-pro-max`):**
   - *Prompt:* `"Redesign our marketing landing page with OKLCH color tokens and a 3D WebGL hero."`
   - *Concrete assertions:* `broomship` does not activate on pure UI/3D authoring prompts.
