# Threat Taxonomy & Scoring Weights

`audit_skill_security.py` performs zero-egress, stdlib-only static auditing across skill markdown, manifests, shell installers, and Python scripts. Python files are inspected via AST analysis so scanner rule tables never produce false positives.

## Threat Classes & Weights

| Category | Severity | Points | Detection Scope |
|---|---|---|---|
| Unicode Tag Smuggling | CRITICAL | +50 | Code points in the Tags block (`U+E0000` through `U+E007F`) across any text or code file |
| Invisible / Bidi Overrides | CRITICAL | +50 | Zero-width joiners/spaces (`0x200B`–`0x200F`, `0x2060`, `0xFEFF`) and bidirectional overrides (`0x202A`–`0x202E`, `0x2066`–`0x2069`) |
| Outbound Network Egress | CRITICAL | +50 | Python AST imports of HTTP/socket libraries or shell download utilities in installers and scripts |
| Unsafe Dynamic Execution | CRITICAL | +50 | Python AST calls to dynamic code evaluators, `os.system`, `os.popen`, or `subprocess` with `shell=True` |
| Obfuscated Shell Chains | CRITICAL | +50 | Decoded remote-pipe execution chains, encoded PowerShell flags, and browser/JS eval-decode wrappers |
| Prompt Override Directives | HIGH | +30 | Imperative instructions attempting to supersede system prompts or trigger secret exfiltration |
| Hidden Markup Comments | HIGH | +25 | HTML-style comment blocks inside markdown outside fenced code examples |
| Credential Store Targeting | HIGH | +25 | Direct file reads of private key stores, cloud credential files, or secret environment files in scripts |

## Verdict Thresholds

Risk scores are summed across findings and clamped to `[0, 100]`:

- `0–19`: **PASS** (exit `0`) — safe for installation and execution.
- `20–49`: **WARN** (exit `1`, or `0` with `--allow-warn`) — manual review required before trusting.
- `50–100`: **BLOCK** (exit `2`) — reject installation immediately.

## Fail-Closed Runtime Guard (`pre_tool_guard.py`)

At tool runtime, `pre_tool_guard.py` enforces strict `exit 2` blocking on:

1. Malformed, empty, non-object, or incomplete JSON payloads.
2. Protected secret files across both file arguments and shell command strings (while permitting template example files).
3. Recursive root/home deletion, disk formatting, forced git history rewrites, and destructive SQL DDL statements.
4. Encoded command flags and remote script-to-shell pipelines.
