# broomship

`broomship` is a zero-egress security, readiness-hardening, and merge-proof skill for coding agents. It installs fail-closed `exit 2` tool hooks, audits third-party skills for Unicode smuggling and Python AST evasion, scans repositories across four production-readiness passes, and requires real command evidence before an agent can report a task done.

## Table of Contents

- [How it works](#how-it-works)
- [Installation](#installation)
- [The Basic Workflow](#the-basic-workflow)
- [Benchmarks & Proof](#benchmarks--proof)
- [What's Inside](#whats-inside)
- [Philosophy](#philosophy)
- [Changelog](#changelog)
- [Updating](#updating)
- [License](#license)

## How it works

Coding agents frequently install unvetted skills, attempt destructive shell commands, or declare tasks finished without executing tests. `broomship` replaces prose reminders with deterministic Python standard-library gates.

When invoked via `/broom-me` or `/broomship`, the agent executes four sequential stages:

1. **Harness diagnostics (`skill_doctor.py`):** Audits skill metadata against context-window cliffs (`<= 2,000` characters for Claude Code, `<= 4,000` for Codex), line bloat, broken relative links, and trigger collisions.
2. **Skill and tool security (`audit_skill_security.py` + `pre_tool_guard.py`):** Scans skill directories for invisible Unicode tags, hidden HTML directives, prompt overrides, obfuscated AST/builtins dynamic execution, and outbound network egress, while enforcing a fail-closed `exit 2` hook on live tool calls.
3. **Read-only readiness scan (`repo_readiness_scan.py`):** Scores application code across Security, Backend/DB, UI Anti-Slop, and Launch Hygiene (`0` to `100`) so the agent fixes concrete findings and re-scores before merge.
4. **Verification receipt (`collect_evidence.py`):** Runs repository tests, records `git diff --stat`, writes `EVIDENCE.md` and `.broomship/REPORT.md`, and enforces a `Stop`-hook gate that exits `2` until every required section passes.

All scripts use Python 3.10+ standard library modules only, require zero API keys, and make zero outbound network calls. `--health-url` in `collect_evidence.py` is restricted to loopback hosts (`127.0.0.1`, `localhost`, `[::1]`).

## Installation

### Universal CLI (`skills.sh`)

```bash
npx skills add deveshpunjabi/broomship
```

### Claude Code Plugin (automatic hooks and `/broom-me` command)

```bash
/plugin marketplace add deveshpunjabi/broomship
/plugin install broomship@broomship-marketplace
```

The Claude Code plugin manifest at [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) registers [`hooks/hooks.json`](hooks/hooks.json) (cross-platform fail-closed `python3` -> `python` -> `py -3` -> `exit 2` resolver using `${CLAUDE_PLUGIN_ROOT}`) and [`commands/broom-me.md`](commands/broom-me.md).

### Antigravity, Codex, Cursor, and Gemini CLI

- **Antigravity:** Copy `.agents/skills/broomship` into your workspace `.agents/skills/` directory or install via `npx skills add deveshpunjabi/broomship`.
- **OpenAI Codex:** Local marketplace metadata lives in [`.agents/plugins/marketplace.json`](.agents/plugins/marketplace.json), plugin metadata in [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json), and skill metadata in [`.agents/skills/broomship/agents/openai.yaml`](.agents/skills/broomship/agents/openai.yaml). Invoke `pre_tool_guard.py --input payload.json` in CI or wrapper scripts.
- **Cursor:** Plugin metadata lives in [`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json). Wire `beforeShellExecution` and `beforeReadFile` hooks using [`.agents/skills/broomship/references/hook-templates.md`](.agents/skills/broomship/references/hook-templates.md).
- **Gemini CLI:** Extension manifest lives at [`gemini-extension.json`](gemini-extension.json).

### Offline Copy-Only Installers

Clone first, inspect the script, and run `--dry-run` before copying. Both installers contain zero network commands and automatically configure the copied `assets/hooks.json` for your verified local Python interpreter:

```bash
# macOS / Linux
./install.sh --dry-run
./install.sh

# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\install.ps1 --dry-run
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

For native Windows `cmd.exe` or PowerShell hook setups without POSIX `sh`, use [`.agents/skills/broomship/assets/hooks.windows.json`](.agents/skills/broomship/assets/hooks.windows.json).

## The Basic Workflow

Run the full pre-PR pipeline before opening a pull request:

```bash
python .agents/skills/broomship/scripts/broom_me.py --repo . --json
```

Or run individual stages when investigating a specific gate:

```bash
# 1. Harness diagnostics
python .agents/skills/broomship/scripts/skill_doctor.py . --json

# 2. Zero-egress security audit on a third-party skill
python .agents/skills/broomship/scripts/audit_skill_security.py /path/to/skill --json

# 3. Verify fail-closed PreToolUse guard exits 2 on empty object
printf '{}' | python .agents/skills/broomship/scripts/pre_tool_guard.py

# 4. Verify Stop gate against generated report
python .agents/skills/broomship/scripts/collect_evidence.py --check-gate .broomship/REPORT.md
```

## Benchmarks & Proof

All security numbers below come from a **deterministic fixture benchmark** ([`benchmarks/run_security_benchmark.py`](benchmarks/run_security_benchmark.py)) containing 100 hand-authored adversarial payloads and benign developer regressions, executed live in CI and committed to [`benchmarks/results.json`](benchmarks/results.json). It is a deterministic regression suite, not an external red-team certification.

![broomship default pre-PR sweep output alongside fail-closed guard and generated REPORT.md](assets/demo-sweep.png)

| Deterministic Fixture Check | Result | Target |
|---|---|---|
| Adversarial payloads (`pre_tool_guard.py` + `audit_skill_security.py`) | `73 / 73` blocked (`100.0%` recall) | `100%` |
| Benign developer commands and clean skill fixtures | `0 / 27` false positives (`0.0%` FPR) | `0%` |
| Self-audit risk score (`audit_skill_security.py .`) | `0 / 100` (`PASS`) | `0` |
| Self readiness score (`repo_readiness_scan.py .`) | `100 / 100` (`PASS`, `0` findings) | `>= 80` |
| Skill Doctor health card (`skill_doctor.py .`) | `Grade A` (`100 / 100`, `0` collisions) | `Grade A` |
| Description-driven trigger routing (`run_evals.py`) | `5 / 5` positive, `6 / 6` negative | `100%` |

Newly covered red-team vectors in the 100-case deterministic fixture suite include nested shell wrappers (`sh -c`, `bash -c`, `zsh -c`), two-step download-and-execute chains, `eval $(... base64 -d)` subshells, `find / -delete`, destructive/egress inline `python -c`/`node -e`, shell glob credential lookups, recursive root `chmod`/`chown` wipes, constant-folded `getattr(builtins, ...)` and `builtins.__dict__` AST evasions, aliased dynamic execution, indirect `importlib` lookups, and `subprocess` shell-wrapper egress.

See [`benchmarks/README.md`](benchmarks/README.md) for reproduction commands.

## What's Inside

- [`.agents/skills/broomship/SKILL.md`](.agents/skills/broomship/SKILL.md) — 78-line agent skill specification and command router.
- [`.agents/skills/broomship/scripts/pre_tool_guard.py`](.agents/skills/broomship/scripts/pre_tool_guard.py) — Fail-closed `exit 2` `PreToolUse` guard with nested-shell unwrapping and glob/credential protection.
- [`.agents/skills/broomship/scripts/audit_skill_security.py`](.agents/skills/broomship/scripts/audit_skill_security.py) — Zero-egress Unicode, HTML-comment, Python AST, JS/TS, and shell security scanner.
- [`.agents/skills/broomship/scripts/broom_me.py`](.agents/skills/broomship/scripts/broom_me.py) — End-to-end `/broom-me` orchestrator.
- [`.agents/skills/broomship/scripts/skill_doctor.py`](.agents/skills/broomship/scripts/skill_doctor.py) — Grade A-F harness health, context-budget, and collision linter.
- [`.agents/skills/broomship/scripts/repo_readiness_scan.py`](.agents/skills/broomship/scripts/repo_readiness_scan.py) — Read-only 4-pass readiness scanner (`0` to `100`).
- [`.agents/skills/broomship/scripts/collect_evidence.py`](.agents/skills/broomship/scripts/collect_evidence.py) — `EVIDENCE.md` and `.broomship/REPORT.md` generator with `Stop`-hook `--check-gate`.
- [`.agents/skills/broomship/references/`](.agents/skills/broomship/references/) — 1-level guides for threat patterns, cross-platform hooks, and 4-pass hardening.
- [`hooks/hooks.json`](hooks/hooks.json) and [`commands/broom-me.md`](commands/broom-me.md) — Claude Code plugin hook and slash-command declarations.
- [`SECURITY.md`](SECURITY.md) — Security scope, boundaries, and vulnerability reporting.

## Philosophy

- **Fail closed by default.** Empty payloads, malformed JSON, missing tool identities, and unavailable interpreters exit `2` instead of silently allowing execution.
- **Verify rather than trust.** Static regex and AST audits catch common hazards fast, while `collect_evidence.py` forces actual test commands to pass before completion.
- **Zero hidden dependencies.** Every verification gate runs on Python 3.10+ stdlib with zero telemetry, zero remote calls, and readable source code.
- **State boundaries plainly.** Static heuristics and deterministic fixture suites do not replace OS sandboxing, dynamic penetration testing, or human security review.

## Changelog

See [`CHANGELOG.md`](CHANGELOG.md) for the `v1.0.0` release notes.

## Updating

```bash
# Via skills.sh CLI
npx skills add deveshpunjabi/broomship

# Via git clone
git pull origin main
```

## License

MIT License. See [`LICENSE`](LICENSE).
