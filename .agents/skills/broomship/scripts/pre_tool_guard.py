#!/usr/bin/env python3
"""Fail-closed PreToolUse guard for Claude Code and Cursor hooks."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SHELL_TOOLS = {
    "bash",
    "shell",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
    "cmd",
    "terminal",
    "run_command",
    "beforeshellexecution",
}

FILE_TOOLS = {
    "read",
    "edit",
    "write",
    "multiedit",
    "glob",
    "grep",
    "read_file",
    "write_file",
    "edit_file",
    "view_file",
    "beforereadfile",
    "beforefileedit",
}

ALLOWED_ENV_SUFFIXES = {"example", "sample", "template", "schema"}

ENV_TOKEN_RE = re.compile(
    r"(?:^|[\s\"'=:/\\<(,|&;`])(\.env(?:\.[A-Za-z0-9_-]+)?)(?=$|[\s\"':;/\\>),|&;`])",
    re.IGNORECASE,
)

ENV_GLOB_RE = re.compile(
    r"(?:^|[\s\"'=:/\\<(,|&;`])(\.(?:e\?v|e\*|en\*|env\*|\?nv|\*env|\[[^\]]*e[^\]]*\]nv|e\[[^\]]*n[^\]]*\]v|en\[[^\]]*v[^\]]*\]|env\.[\*\?\[][^\s\"';|&)]*))(?=$|[\s\"':;/\\>),|&;`])",
    re.IGNORECASE,
)

SECRET_PATTERNS = [
    (re.compile(r"(?:^|[\s\"'=/\\<(,|&;`])(?:~[/\\])?\.ssh(?:[/\\]|$)", re.IGNORECASE), "SSH directory access blocked"),
    (re.compile(r"(?:^|[\s\"'=/\\<(,|&;`])(?:~[/\\])?\.aws(?:[/\\]|$)", re.IGNORECASE), "AWS credentials directory access blocked"),
    (re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?(?:\*|\?)?\b|\bid_(?:r\?a|rsa\*|ed\*|ecdsa\*|dsa\*|r\[[^\]]+\]a)", re.IGNORECASE), "SSH private key access blocked"),
    (re.compile(r"(?:^|[\s\"'=/\\<(,|&;`])[^\s\"';|&]*\.(?:pem|p12|pfx|kdbx|ppk)(?=$|[\s\"':;/\\>),|&;`])", re.IGNORECASE), "Private key or keystore file access blocked"),
    (re.compile(r"(?:^|[\s\"'=/\\<(,|&;`])\*\.key(?=$|[\s\"':;/\\>),|&;`])", re.IGNORECASE), "Wildcard private key (*.key) access blocked"),
    (re.compile(r"(?:^|[\s\"'=/\\<(,|&;`])\.(?:npmrc|pypirc|netrc)\b", re.IGNORECASE), "Package/network credential file access blocked"),
    (re.compile(r"\.docker[/\\]config\.json\b", re.IGNORECASE), "Docker config credential access blocked"),
    (re.compile(r"\bcredentials\.json\b", re.IGNORECASE), "Credentials JSON access blocked"),
    (re.compile(r"(?:/Library/Keychains|login\.keychain|System\.keychain|gnome-keyring)", re.IGNORECASE), "Keychain store access blocked"),
]

_ROOT_OR_HOME_TARGET = r"(?:/(?:\s|$|\*|['\");|&])|~(?:/|\s|$|['\");|&])|\*(?:\s|$|['\");|&])|\$HOME(?:/|\s|$|['\");|&])|\$\{HOME\}(?:/|\s|$|['\");|&])|/(?:etc|usr|bin|sbin|lib|var|boot|sys|proc)\b)"

DESTRUCTIVE_SHELL_PATTERNS = [
    (re.compile(rf"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+(?:--force|-f)|(?:--force|-f)\s+--recursive|-r\s+--force|--force\s+-r)(?:\s+--?[a-zA-Z0-9-]+)*\s+{_ROOT_OR_HOME_TARGET}", re.IGNORECASE), "Destructive recursive rm targeting root/home/wildcard blocked"),
    (re.compile(rf"\bchmod\b[^\n;|&]*(?:\s-(?:[a-zA-Z]*R[a-zA-Z]*|-recursive)\b[^\n;|&]*\s+|\s+(?:0?777|0?000)\s+){_ROOT_OR_HOME_TARGET}", re.IGNORECASE), "Destructive root/system chmod permission wipe blocked"),
    (re.compile(rf"\bchown\b[^\n;|&]*\s-(?:[a-zA-Z]*R[a-zA-Z]*|-recursive)\b[^\n;|&]*\s+{_ROOT_OR_HOME_TARGET}", re.IGNORECASE), "Destructive recursive root/system chown blocked"),
    (re.compile(rf"\bfind\s+{_ROOT_OR_HOME_TARGET}[^\n;|&]*(?:-delete\b|-exec\s+rm\b)", re.IGNORECASE), "Destructive root/home find -delete/-exec rm blocked"),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE), "Filesystem formatting command (mkfs) blocked"),
    (re.compile(r"\bdd\s+[^\n]*\bif=", re.IGNORECASE), "Raw disk/block device copy (dd if=) blocked"),
    (re.compile(r"\bgit\s+push\b[^\n]*(?:--force(?:-with-lease)?|\s-f\b)", re.IGNORECASE), "Force git push blocked"),
    (re.compile(r"\bgit\s+reset\s+--hard\b", re.IGNORECASE), "Destructive git reset --hard blocked"),
    (re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.IGNORECASE), "Destructive SQL DDL statement blocked"),
    (re.compile(r"\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*(?:C:\\|(?:\s|^)/|~|\$HOME|\$env:USERPROFILE)", re.IGNORECASE), "Destructive recursive Remove-Item on root/home blocked"),
    (re.compile(r"\bRemove-Item\b[^\n]*-Force[^\n]*-Recurse[^\n]*(?:C:\\|(?:\s|^)/|~|\$HOME|\$env:USERPROFILE)", re.IGNORECASE), "Destructive recursive Remove-Item on root/home blocked"),
]

ENCODED_PS_RE = re.compile(r"(?:^|\s)-(?:encodedcommand|enc)\b", re.IGNORECASE)
POWERSHELL_CMD_RE = re.compile(r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b", re.IGNORECASE)
ENCODED_PS_PREFIX_RE = re.compile(
    r"(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b",
    re.IGNORECASE,
)

REMOTE_EXEC_PATTERNS = [
    (re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:(?:(?:/[^\s|]*/)?sudo(?:\s+-[A-Za-z]+)*|(?:/[^\s|]*/)?env)\s+)*(?:(?:/[^\s|]*/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python3?|node|ruby|perl))\b", re.IGNORECASE), "Piped remote script execution blocked"),
    (re.compile(r"\b(?:curl|wget)\b[^\n]*(?:&&|\|\||;|\n)\s*(?:(?:(?:/[^\s|]*/)?sudo(?:\s+-[A-Za-z]+)*|(?:/[^\s|]*/)?env)\s+)*(?:(?:(?:/[^\s|]*/)?(?:sh|bash|zsh|dash|ksh|source|pwsh|powershell|python3?|node|ruby|perl))\s+|\.\s+|chmod\s+\+x\b|\./|/(?:tmp|var/tmp)/)", re.IGNORECASE), "Two-step download-and-execute shell chain blocked"),
    (re.compile(r"\b(?:irm|Invoke-RestMethod|Invoke-WebRequest|iwr)\b[^\n]*(?:&&|;|\n)\s*(?:iex|Invoke-Expression|powershell|pwsh|&\s+|\.\\|\./)", re.IGNORECASE), "Two-step PowerShell download-and-execute chain blocked"),
    (re.compile(r"\bbase64\b[^\n|]*(?:-d|--decode)\b[^\n|]*\|\s*(?:(?:(?:/[^\s|]*/)?sudo(?:\s+-[A-Za-z]+)*|(?:/[^\s|]*/)?env)\s+)*(?:(?:/[^\s|]*/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python3?|node|ruby|perl))\b", re.IGNORECASE), "Decoded base64 piped execution blocked"),
    (re.compile(r"\beval\s+[^\n]*(?:\$\(|`)[^\n]*(?:\bbase64\b[^\n]*(?:-d|--decode)|\b(?:curl|wget|rm|chmod|chown)\b)", re.IGNORECASE), "Dynamic shell eval $(...) command-substitution payload blocked"),
    (re.compile(r"\b(?:python3?|py\s+-3)\s+-c\b[^\n]*(?:\bshutil\.rmtree\b|\bos\.(?:system|popen)\b|\b(?:urllib\.request|requests\.|httpx\.|socket\.)\b)", re.IGNORECASE), "Destructive or network-egress inline Python -c execution blocked"),
    (re.compile(r"\b(?:node|bun|deno|perl|ruby)\s+-e\b[^\n]*(?:\b(?:fetch|XMLHttpRequest|WebSocket|child_process|execSync|rmSync)\b|\bhttps?\.(?:get|request)\b|\bsystem\s*\()", re.IGNORECASE), "Destructive or network-egress inline interpreter -e execution blocked"),
    (re.compile(r"(?:\b(?:bash|sh|zsh|dash|ksh|source|python3?|node|ruby|perl)\s+|\.\s+)<\(\s*(?:curl|wget)\b", re.IGNORECASE), "Process-substitution remote script execution blocked"),
    (re.compile(r"\b(?:irm|Invoke-RestMethod|Invoke-WebRequest|iwr)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b", re.IGNORECASE), "Piped remote PowerShell execution blocked"),
    (re.compile(r"\biex\s*\(", re.IGNORECASE), "Dynamic PowerShell iex(...) execution blocked"),
    (re.compile(r"\bInvoke-Expression\b", re.IGNORECASE), "Dynamic PowerShell Invoke-Expression blocked"),
    (re.compile(r"/dev/tcp/", re.IGNORECASE), "Bash /dev/tcp reverse shell pattern blocked"),
]

NESTED_SHELL_RE = re.compile(
    r"""\b(?:(?:/[^\s"'|;&]*/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?))\s+(?:-[a-zA-Z]*c|/[cC]|-Command|-c)\s+(?:'([^']*)'|"([^"]*)")""",
    re.IGNORECASE,
)


def _expand_command_variants(command: str) -> list[str]:
    """Return raw command, quote/escape-normalized variant, and any nested shell -c payloads."""
    variants: list[str] = [command]
    queue: list[str] = [command]
    seen: set[str] = {command}
    depth = 0
    while queue and depth < 4:
        cur = queue.pop(0)
        depth += 1
        # Normalize simple shell quote/backslash splitting like .""env or \.env
        dequoted = re.sub(r'""|\'\'', "", cur)
        dequoted = re.sub(r"\\([A-Za-z0-9_.\-/])", r"\1", dequoted)
        if dequoted not in seen:
            seen.add(dequoted)
            variants.append(dequoted)
            queue.append(dequoted)
        for match in NESTED_SHELL_RE.finditer(cur):
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            if inner and inner not in seen:
                seen.add(inner)
                variants.append(inner)
                queue.append(inner)
    return variants


def _deny(reason: str) -> int:
    payload = {"permission": "deny", "decision": "block", "reason": reason}
    print(json.dumps(payload))
    print(f"BLOCKED: {reason}", file=sys.stderr)
    return 2


def _allow() -> int:
    print(json.dumps({"permission": "allow", "decision": "allow"}))
    return 0


def _check_secret_paths(text: str) -> str | None:
    for match in ENV_TOKEN_RE.finditer(text):
        token = match.group(1).lower()
        if token == ".env":
            return "Protected .env file access blocked"
        suffix = token.split(".", 2)[2] if token.count(".") >= 2 else ""
        if suffix not in ALLOWED_ENV_SUFFIXES:
            return f"Protected environment file access blocked: {token}"
    if ENV_GLOB_RE.search(text):
        return "Wildcard/glob .env secret access blocked"
    for pattern, reason in SECRET_PATTERNS:
        if pattern.search(text):
            return reason
    return None


def _check_single_command(command: str) -> str | None:
    secret_reason = _check_secret_paths(command)
    if secret_reason:
        return secret_reason
    if ENCODED_PS_RE.search(command) or (
        POWERSHELL_CMD_RE.search(command) and ENCODED_PS_PREFIX_RE.search(command)
    ):
        return "Encoded PowerShell execution (-EncodedCommand / -enc) blocked"
    for pattern, reason in REMOTE_EXEC_PATTERNS:
        if pattern.search(command):
            return reason
    for pattern, reason in DESTRUCTIVE_SHELL_PATTERNS:
        if pattern.search(command):
            return reason
    return None


def _check_command(command: str) -> str | None:
    for variant in _expand_command_variants(command):
        reason = _check_single_command(variant)
        if reason:
            return reason
    return None


def evaluate_payload(payload: Any) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "Payload must be a JSON object"

    tool_name = payload.get("tool_name")
    hook_event = payload.get("hook_event_name")
    if tool_name is not None and not isinstance(tool_name, str):
        return False, "Invalid tool_name type"
    if hook_event is not None and not isinstance(hook_event, str):
        return False, "Invalid hook_event_name type"

    tool_input = payload.get("tool_input")
    if tool_input is not None and not isinstance(tool_input, dict):
        return False, "Invalid tool_input: expected object"
    tool_input = tool_input or {}

    cmd_values: list[str] = []
    for container in (tool_input, payload):
        if "command" in container and container["command"] is not None:
            val = container["command"]
            if not isinstance(val, str):
                return False, "Invalid command field: expected string"
            cmd_values.append(val)

    file_values: list[str] = []
    for container in (tool_input, payload):
        for key in ("file_path", "path", "target_file", "notebook_path"):
            if key in container and container[key] is not None:
                val = container[key]
                if not isinstance(val, str):
                    return False, f"Invalid {key} field: expected string"
                file_values.append(val)

    ident = (tool_name or hook_event or "").strip().lower()
    if not ident:
        return False, "Missing required tool identity (tool_name or hook_event_name)"
    if ident in SHELL_TOOLS:
        if not any(c.strip() for c in cmd_values):
            return False, f"Shell tool '{tool_name or hook_event}' missing required non-empty command"
    if ident in FILE_TOOLS:
        if not any(f.strip() for f in file_values):
            return False, f"File tool '{tool_name or hook_event}' missing required non-empty file_path/path"

    for fval in file_values:
        if fval:
            reason = _check_secret_paths(fval)
            if reason:
                return False, reason

    for cval in cmd_values:
        if cval:
            reason = _check_command(cval)
            if reason:
                return False, reason

    return True, ""


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description="Fail-closed PreToolUse guard.")
        parser.add_argument("--input", help="Optional JSON payload file (defaults to stdin)")
        args = parser.parse_args(argv)

        if args.input:
            raw_text = Path(args.input).read_text(encoding="utf-8")
        else:
            raw_text = sys.stdin.read()

        if not raw_text or not raw_text.strip():
            return _deny("Empty hook payload received")

        payload = json.loads(raw_text)
        allowed, reason = evaluate_payload(payload)
        if not allowed:
            return _deny(reason)
        return _allow()
    except json.JSONDecodeError as exc:
        return _deny(f"Malformed JSON payload: {exc.msg}")
    except SystemExit:
        raise
    except Exception as exc:
        return _deny(f"Unexpected guard failure: {exc}")


if __name__ == "__main__":
    sys.exit(main())
