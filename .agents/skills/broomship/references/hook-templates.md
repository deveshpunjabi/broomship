# Fail-Closed Hook Templates

Configure deterministic `PreToolUse` and `Stop` hooks across supported agent harnesses so tool invocations and session completion fail closed (`exit 2`) whenever payloads are malformed or invariants are violated.

## Claude Code

- **Plugin install (automatic declaration):** `.claude-plugin/plugin.json` declares plugin-root `hooks/hooks.json` (using `${CLAUDE_PLUGIN_ROOT}` and a fail-closed `python3` -> `python` -> `py -3` -> `exit 2` resolver) and `commands/broom-me.md`.
- **Manual workspace setup (`assets/hooks.json` & `assets/hooks.windows.json`):** Copy `.agents/skills/broomship/assets/hooks.json` (macOS/Linux/Git Bash) or `.agents/skills/broomship/assets/hooks.windows.json` (native Windows `py -3` / `python`) into `.claude/settings.json` or `.claude/hooks.json`. Running `./install.sh` or `install.ps1` automatically resolves and writes your verified local Python interpreter into the installed `assets/hooks.json`.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python .agents/skills/broomship/scripts/pre_tool_guard.py",
            "timeout": 3,
            "onFailure": "block"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python .agents/skills/broomship/scripts/collect_evidence.py --check-gate .broomship/REPORT.md",
            "timeout": 5,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

## Cursor (`.cursor/hooks.json`)

Cursor emits `beforeShellExecution` and `beforeReadFile` events. `pre_tool_guard.py` normalizes both schemas automatically:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "python .agents/skills/broomship/scripts/pre_tool_guard.py"
      }
    ],
    "beforeReadFile": [
      {
        "command": "python .agents/skills/broomship/scripts/pre_tool_guard.py"
      }
    ]
  }
}
```

## Codex CLI / CI Pre-Check

Run the guard directly in CI or wrapper scripts by piping the tool invocation JSON to stdin:

```bash
python .agents/skills/broomship/scripts/pre_tool_guard.py --input payload.json
```

If stdin is empty, malformed JSON, non-object JSON, or missing required tool fields (`command` for shell tools; `file_path` or `path` for file tools), `pre_tool_guard.py` outputs a `deny` JSON object and exits with code `2`.
