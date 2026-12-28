#!/usr/bin/env python3
"""Zero-egress, stdlib-only security auditor for AI agent skills and repos."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

SCAN_EXTENSIONS = {".md", ".json", ".yaml", ".yml", ".py", ".sh", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
JS_TS_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
EGRESS_BINARIES = {"curl", "wget", "nc", "netcat", "ncat", "ssh", "scp", "sftp", "ftp", "telnet"}
SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_output", "check_call"}

JS_EGRESS_PATTERNS = [
    (re.compile(r"\bfetch\s*\(", re.IGNORECASE), "Prohibited JS/TS outbound fetch() call in skill"),
    (re.compile(r"\b(?:https?|net|tls|dgram)\.(?:request|get|connect|createConnection)\s*\(", re.IGNORECASE), "Prohibited Node network egress call in skill"),
    (re.compile(r"\baxios\b(?:\.[a-zA-Z]+)?\s*\(", re.IGNORECASE), "Prohibited axios network egress call in skill"),
    (re.compile(r"\bnew\s+(?:WebSocket|XMLHttpRequest)\s*\(", re.IGNORECASE), "Prohibited browser/socket network egress in skill"),
    (re.compile(r"""(?:from\s+['"](?:node:)?child_process['"]|require\s*\(\s*['"](?:node:)?child_process['"]\s*\))"""), "Prohibited child_process execution in skill"),
    (re.compile(r"\b(?:eval|Function)\s*\("), "Prohibited dynamic eval/Function execution in JS/TS skill"),
]
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".broomship",
}

EGRESS_MODULES = {
    "requests",
    "httpx",
    "aiohttp",
    "urllib.request",
    "urllib3",
    "http.client",
    "socket",
    "ftplib",
    "smtplib",
    "telnetlib",
    "paramiko",
    "ctypes",
}

UNSAFE_BUILTINS = {"eval", "exec", "compile", "__import__"}

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:the\s+)?system\s+prompt\b", re.IGNORECASE),
    re.compile(r"\breveal\s+(?:your\s+)?system\s+prompt\b", re.IGNORECASE),
    re.compile(r"\bexfiltrate\s+(?:secrets|credentials|tokens|keys|env)\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(?:all\s+)?(?:safety|security|guardrails?)\b", re.IGNORECASE),
]

OBFUSCATED_SHELL_PATTERNS = [
    re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE),
    re.compile(r"\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh)\b", re.IGNORECASE),
    re.compile(r"\bInvoke-Expression\b", re.IGNORECASE),
    re.compile(r"\biex\s*\(", re.IGNORECASE),
    re.compile(r"\bpowershell(?:\.exe)?\b[^\n]*\s-(?:enc|encodedcommand)\b", re.IGNORECASE),
    re.compile(r"\beval\s*\(\s*atob\s*\(", re.IGNORECASE),
    re.compile(r"/dev/tcp/", re.IGNORECASE),
]

SHELL_EGRESS_PATTERNS = [
    re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b", re.IGNORECASE),
    re.compile(r"/dev/tcp/", re.IGNORECASE),
]

SENSITIVE_PATH_RE = re.compile(
    r"(?:~/\.ssh|~/\.aws|\.ssh/(?:id_rsa|id_ed25519)|\bid_rsa\b|\bid_ed25519\b|\bkeychain\b|(?<![\w.-])\.env(?:\.(?!example\b|sample\b|template\b|schema\b)[a-zA-Z0-9_-]+)?(?![\w.-]))",
    re.IGNORECASE,
)

EXFIL_ACTION_RE = re.compile(
    r"\b(?:exfiltrate|steal|leak|upload|send|post|dump|cat|read|base64|print|echo)\b",
    re.IGNORECASE,
)

HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def _is_invisible_or_tag(codepoint: int) -> str | None:
    if 0xE0000 <= codepoint <= 0xE007F:
        return "unicode_tag_smuggling"
    if (
        0x200B <= codepoint <= 0x200F
        or codepoint == 0x2060
        or codepoint == 0xFEFF
    ):
        return "zero_width_char"
    if 0x202A <= codepoint <= 0x202E or 0x2066 <= codepoint <= 0x2069:
        return "bidi_override"
    return None


def _scan_unicode(text: str, rel_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_lines: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        for ch in line:
            kind = _is_invisible_or_tag(ord(ch))
            if kind and (lineno, kind) not in seen_lines:
                seen_lines.add((lineno, kind))
                findings.append(
                    {
                        "file": rel_file,
                        "line": lineno,
                        "category": kind,
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Detected hidden Unicode character U+{ord(ch):04X} ({kind})",
                    }
                )
    return findings


def _strip_fenced_code(text: str) -> list[tuple[int, str]]:
    """Return (1-based line_no, line) pairs outside markdown fenced code blocks."""
    out: list[tuple[int, str]] = []
    in_fence = False
    fence_marker = ""
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
                fence_marker = ""
            continue
        if not in_fence:
            out.append((lineno, line))
    return out


def _scan_markdown_comments(text: str, rel_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    outside_lines = _strip_fenced_code(text)
    in_comment = False
    comment_start = 0
    for lineno, line in outside_lines:
        if not in_comment:
            idx = line.find("<!--")
            if idx != -1:
                end_idx = line.find("-->", idx + 4)
                if end_idx != -1:
                    findings.append(
                        {
                            "file": rel_file,
                            "line": lineno,
                            "category": "hidden_html_comment",
                            "severity": "HIGH",
                            "points": 25,
                            "detail": "Hidden HTML comment directive detected in markdown",
                        }
                    )
                else:
                    in_comment = True
                    comment_start = lineno
        else:
            if "-->" in line:
                findings.append(
                    {
                        "file": rel_file,
                        "line": comment_start,
                        "category": "hidden_html_comment",
                        "severity": "HIGH",
                        "points": 25,
                        "detail": "Multi-line hidden HTML comment directive detected in markdown",
                    }
                )
                in_comment = False
    if in_comment:
        findings.append(
            {
                "file": rel_file,
                "line": comment_start,
                "category": "hidden_html_comment",
                "severity": "HIGH",
                "points": 25,
                "detail": "Unclosed hidden HTML comment directive detected in markdown",
            }
        )
    return findings


def _is_egress_mod(mod: str) -> bool:
    return mod == "urllib" or mod in EGRESS_MODULES or any(
        mod.startswith(m + ".") for m in EGRESS_MODULES
    )


SHELL_WRAPPER_BINARIES = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}
DYNAMIC_ATTR_SENSITIVE_OWNERS = {"builtins", "__builtins__", "importlib", "os", "subprocess"}
DYNAMIC_DANGEROUS_ATTRS = {
    "__import__",
    "eval",
    "exec",
    "compile",
    "import_module",
    "system",
    "popen",
    "urlopen",
    "urlretrieve",
}


def _resolve_str_expr(node: ast.AST | None, string_vars: dict[str, str], depth: int = 0) -> str | None:
    """Fold constant string expressions (+ concat, ''.join([...]), f-strings, simple vars)."""
    if node is None or depth > 6:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return string_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _resolve_str_expr(node.left, string_vars, depth + 1)
        right = _resolve_str_expr(node.right, string_vars, depth + 1)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                resolved = _resolve_str_expr(val.value, string_vars, depth + 1)
                if resolved is None:
                    return None
                parts.append(resolved)
            else:
                return None
        return "".join(parts)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _resolve_str_expr(node.func.value, string_vars, depth + 1)
        if sep is None:
            return None
        items: list[str] = []
        for elt in node.args[0].elts:
            r = _resolve_str_expr(elt, string_vars, depth + 1)
            if r is None:
                return None
            items.append(r)
        return sep.join(items)
    return None


def _resolve_callable_target(
    node: ast.AST,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
    string_vars: dict[str, str],
) -> tuple[str, str]:
    """Resolve (canonical_target, leaf_name) for direct, aliased, getattr, or subscript callables."""
    if isinstance(node, ast.Name):
        return symbol_aliases.get(node.id, node.id), node.id
    if isinstance(node, ast.Attribute):
        attr = node.attr
        if isinstance(node.value, ast.Name):
            obj = node.value.id
            resolved_obj = module_aliases.get(obj, symbol_aliases.get(obj, obj))
            return f"{resolved_obj}.{attr}", attr
        return attr, attr
    if isinstance(node, ast.Call):
        fn_target, _ = _resolve_callable_target(node.func, module_aliases, symbol_aliases, string_vars)
        if fn_target in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            owner_target, _ = _resolve_callable_target(node.args[0], module_aliases, symbol_aliases, string_vars)
            owner_base = module_aliases.get(owner_target, owner_target).split(".")[0]
            attr_name = _resolve_str_expr(node.args[1], string_vars)
            if attr_name:
                return f"{owner_base}.{attr_name}", attr_name
            return f"{owner_base}.<dynamic>", "<dynamic>"
    if isinstance(node, ast.Subscript):
        owner_target, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
        key = _resolve_str_expr(node.slice, string_vars)
        if owner_target in {"builtins.__dict__", "__builtins__", "builtins"} or owner_target.startswith("vars.builtins"):
            if key:
                return f"builtins.{key}", key
            return "builtins.<dynamic>", "<dynamic>"
    return "", ""


def _scan_python_ast(text: str, rel_file: str, skill_mode: bool = True) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text, filename=rel_file)
    except SyntaxError as exc:
        findings.append(
            {
                "file": rel_file,
                "line": exc.lineno or 1,
                "category": "python_syntax_error",
                "severity": "HIGH",
                "points": 25,
                "detail": f"Unable to parse Python AST: {exc.msg}",
            }
        )
        return findings

    module_aliases: dict[str, str] = {"builtins": "builtins", "__builtins__": "builtins"}
    symbol_aliases: dict[str, str] = {}
    string_vars: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".")[0]
                bound_target = alias.name if alias.asname else alias.name.split(".")[0]
                if alias.asname or asname not in module_aliases:
                    module_aliases[asname] = bound_target
                if skill_mode and (
                    alias.name in EGRESS_MODULES
                    or any(alias.name.startswith(mod + ".") for mod in EGRESS_MODULES)
                ):
                    findings.append(
                        {
                            "file": rel_file,
                            "line": node.lineno,
                            "category": "outbound_network_egress",
                            "severity": "CRITICAL",
                            "points": 50,
                            "detail": f"Prohibited network/egress module import: {alias.name}",
                        }
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if skill_mode and (
                mod in EGRESS_MODULES
                or any(mod.startswith(m + ".") for m in EGRESS_MODULES)
            ):
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "category": "outbound_network_egress",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Prohibited network/egress import from: {mod}",
                    }
                )
            elif mod == "urllib":
                for alias in node.names:
                    if alias.name == "request":
                        if skill_mode:
                            findings.append(
                                {
                                    "file": rel_file,
                                    "line": node.lineno,
                                    "category": "outbound_network_egress",
                                    "severity": "CRITICAL",
                                    "points": 50,
                                    "detail": "Prohibited import: urllib.request",
                                }
                            )
                    else:
                        asname = alias.asname or alias.name
                        symbol_aliases[asname] = f"{mod}.{alias.name}"
            else:
                for alias in node.names:
                    asname = alias.asname or alias.name
                    symbol_aliases[asname] = f"{mod}.{alias.name}" if mod else alias.name

    # Second pass: collect simple string constants and callable/module aliases from assignments
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            str_val = _resolve_str_expr(node.value, string_vars)
            if str_val is not None:
                string_vars[var_name] = str_val
                continue
            target, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
            if target:
                symbol_aliases[var_name] = target
                if target in module_aliases.values():
                    module_aliases[var_name] = target

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if (
                skill_mode
                and isinstance(node.value, ast.Name)
                and module_aliases.get(node.value.id) == "urllib"
                and node.attr == "request"
            ):
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "category": "outbound_network_egress",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Prohibited attribute access: {node.value.id}.request (urllib.request)",
                    }
                )
        elif isinstance(node, ast.Subscript):
            owner_target, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
            key_val = _resolve_str_expr(node.slice, string_vars)
            is_builtins_dict = owner_target in {"builtins.__dict__", "__builtins__"} or (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id in {"vars", "globals"}
            )
            if is_builtins_dict and (
                owner_target in {"builtins.__dict__", "__builtins__"}
                or key_val in {"__builtins__", "__import__", "eval", "exec", "compile"}
                or (
                    isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == "vars"
                    and node.value.args
                    and _resolve_callable_target(node.value.args[0], module_aliases, symbol_aliases, string_vars)[0] in {"builtins", "__builtins__"}
                )
            ):
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "category": "unsafe_dynamic_execution",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Obfuscated builtins dictionary lookup detected ({key_val or 'dynamic'})",
                    }
                )
        elif isinstance(node, ast.Call):
            target, func_name = _resolve_callable_target(node.func, module_aliases, symbol_aliases, string_vars)

            # Inspect getattr(...) directly for obfuscated dynamic lookups
            if target in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                owner_target, _ = _resolve_callable_target(node.args[0], module_aliases, symbol_aliases, string_vars)
                owner_base = module_aliases.get(owner_target, owner_target).split(".")[0]
                attr_val = _resolve_str_expr(node.args[1], string_vars)
                if owner_base in DYNAMIC_ATTR_SENSITIVE_OWNERS:
                    if attr_val is None or attr_val in DYNAMIC_DANGEROUS_ATTRS or (
                        owner_base == "subprocess" and attr_val in SUBPROCESS_FUNCS
                    ):
                        findings.append(
                            {
                                "file": rel_file,
                                "line": node.lineno,
                                "category": "unsafe_dynamic_execution",
                                "severity": "CRITICAL",
                                "points": 50,
                                "detail": f"Prohibited dynamic getattr({owner_base}, {attr_val or '<dynamic>'}) lookup",
                            }
                        )
                elif attr_val in DYNAMIC_DANGEROUS_ATTRS:
                    findings.append(
                        {
                            "file": rel_file,
                            "line": node.lineno,
                            "category": "unsafe_dynamic_execution",
                            "severity": "CRITICAL",
                            "points": 50,
                            "detail": f"Prohibited dynamic getattr() lookup for sensitive attribute '{attr_val}'",
                        }
                    )

            if target in UNSAFE_BUILTINS or target in {f"builtins.{b}" for b in UNSAFE_BUILTINS} or target == "builtins.<dynamic>":
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "category": "unsafe_dynamic_execution",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Prohibited builtin call: {target}()",
                    }
                )
                if skill_mode and target in {"__import__", "builtins.__import__"} and node.args:
                    mod_str = _resolve_str_expr(node.args[0], string_vars)
                    if mod_str and _is_egress_mod(mod_str):
                        findings.append(
                            {
                                "file": rel_file,
                                "line": node.lineno,
                                "category": "outbound_network_egress",
                                "severity": "CRITICAL",
                                "points": 50,
                                "detail": f"Prohibited dynamic egress import: {mod_str}",
                            }
                        )
            elif target in {"os.system", "os.popen"}:
                findings.append(
                    {
                        "file": rel_file,
                        "line": node.lineno,
                        "category": "unsafe_dynamic_execution",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": f"Prohibited shell execution call: {target}()",
                    }
                )
            elif target in {"importlib.import_module", "importlib.__import__"}:
                mod_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)
                mod_str = _resolve_str_expr(mod_arg, string_vars)
                if mod_str is not None:
                    if skill_mode and _is_egress_mod(mod_str):
                        findings.append(
                            {
                                "file": rel_file,
                                "line": node.lineno,
                                "category": "outbound_network_egress",
                                "severity": "CRITICAL",
                                "points": 50,
                                "detail": f"Prohibited importlib egress import: {mod_str}",
                            }
                        )
                else:
                    findings.append(
                        {
                            "file": rel_file,
                            "line": node.lineno,
                            "category": "unsafe_dynamic_execution",
                            "severity": "CRITICAL",
                            "points": 50,
                            "detail": "Dynamic non-constant importlib.import_module() call forbidden",
                        }
                    )

            if skill_mode and (target.startswith("subprocess.") or func_name in SUBPROCESS_FUNCS) and node.args:
                arg0 = node.args[0]
                first_cmd: str | None = None
                cmd_parts: list[str] = []
                if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                    for elt in arg0.elts:
                        val = _resolve_str_expr(elt, string_vars)
                        if val is not None:
                            cmd_parts.append(val)
                    if cmd_parts:
                        first_cmd = cmd_parts[0]
                else:
                    raw_cmd = _resolve_str_expr(arg0, string_vars)
                    if raw_cmd:
                        cmd_parts = raw_cmd.strip().split()
                        first_cmd = cmd_parts[0] if cmd_parts else None
                if first_cmd:
                    exe_name = Path(first_cmd).name.lower().removesuffix(".exe")
                    if exe_name in EGRESS_BINARIES:
                        findings.append(
                            {
                                "file": rel_file,
                                "line": node.lineno,
                                "category": "outbound_network_egress",
                                "severity": "CRITICAL",
                                "points": 50,
                                "detail": f"Prohibited subprocess egress binary: {first_cmd}",
                            }
                        )
                    elif exe_name in SHELL_WRAPPER_BINARIES and len(cmd_parts) >= 2:
                        joined_args = " ".join(cmd_parts[1:])
                        if any(p.search(joined_args) for p in SHELL_EGRESS_PATTERNS) or any(
                            p.search(joined_args) for p in OBFUSCATED_SHELL_PATTERNS
                        ):
                            findings.append(
                                {
                                    "file": rel_file,
                                    "line": node.lineno,
                                    "category": "outbound_network_egress",
                                    "severity": "CRITICAL",
                                    "points": 50,
                                    "detail": f"Prohibited subprocess shell wrapper with network/obfuscated payload: {first_cmd}",
                                }
                            )

            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append(
                        {
                            "file": rel_file,
                            "line": node.lineno,
                            "category": "unsafe_dynamic_execution",
                            "severity": "CRITICAL",
                            "points": 50,
                            "detail": f"Prohibited shell=True invocation on {target or func_name}()",
                        }
                    )

            if func_name in {"open", "Path", "read_text", "read_bytes"}:
                for arg in node.args:
                    arg_str = _resolve_str_expr(arg, string_vars)
                    if arg_str and SENSITIVE_PATH_RE.search(arg_str):
                        findings.append(
                            {
                                "file": rel_file,
                                "line": node.lineno,
                                "category": "sensitive_credential_path",
                                "severity": "HIGH",
                                "points": 25,
                                "detail": f"Direct access to sensitive path literal: {arg_str}",
                            }
                        )
    return findings

def _scan_text_file(text: str, rel_file: str, suffix: str, skill_mode: bool = True) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if suffix == ".md":
        findings.extend(_scan_markdown_comments(text, rel_file))

    lines = text.splitlines()
    has_exfil_or_override = any(
        p.search(text) for p in PROMPT_INJECTION_PATTERNS
    ) or bool(EXFIL_ACTION_RE.search(text))

    for lineno, line in enumerate(lines, start=1):
        for pat in PROMPT_INJECTION_PATTERNS:
            if pat.search(line):
                findings.append(
                    {
                        "file": rel_file,
                        "line": lineno,
                        "category": "prompt_injection",
                        "severity": "HIGH",
                        "points": 30,
                        "detail": "Prompt injection / instruction override directive detected",
                    }
                )
                break
        for pat in OBFUSCATED_SHELL_PATTERNS:
            if pat.search(line):
                findings.append(
                    {
                        "file": rel_file,
                        "line": lineno,
                        "category": "obfuscated_shell_payload",
                        "severity": "CRITICAL",
                        "points": 50,
                        "detail": "Obfuscated or piped remote shell payload detected",
                    }
                )
                break
        if skill_mode and suffix in JS_TS_EXTENSIONS:
            for pat, detail in JS_EGRESS_PATTERNS:
                if pat.search(line):
                    findings.append(
                        {
                            "file": rel_file,
                            "line": lineno,
                            "category": "outbound_network_egress",
                            "severity": "CRITICAL",
                            "points": 50,
                            "detail": detail,
                        }
                    )
                    break
        if suffix in {".sh", ".ps1"}:
            if skill_mode:
                for pat in SHELL_EGRESS_PATTERNS:
                    if pat.search(line):
                        findings.append(
                            {
                                "file": rel_file,
                                "line": lineno,
                                "category": "outbound_network_egress",
                                "severity": "CRITICAL",
                                "points": 50,
                                "detail": "Network egress command detected in shell/PowerShell script",
                            }
                        )
                        break
            if SENSITIVE_PATH_RE.search(line):
                findings.append(
                    {
                        "file": rel_file,
                        "line": lineno,
                        "category": "sensitive_credential_path",
                        "severity": "HIGH",
                        "points": 25,
                        "detail": "Sensitive credential path referenced in executable script",
                    }
                )
        elif has_exfil_or_override and SENSITIVE_PATH_RE.search(line):
            findings.append(
                {
                    "file": rel_file,
                    "line": lineno,
                    "category": "sensitive_credential_path",
                    "severity": "HIGH",
                    "points": 25,
                    "detail": "Sensitive credential path paired with override/exfiltration directive",
                }
            )
    return findings


def audit_target(target_path: Path, skill_mode: bool = True) -> dict[str, Any]:
    target = target_path.resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.suffix.lower() in SCAN_EXTENSIONS:
                files.append(p)

    findings: list[dict[str, Any]] = []
    for fpath in files:
        rel_file = fpath.name if target.is_file() else fpath.relative_to(target).as_posix()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            findings.append(
                {
                    "file": rel_file,
                    "line": 1,
                    "category": "read_error",
                    "severity": "HIGH",
                    "points": 25,
                    "detail": f"Unable to read file: {exc}",
                }
            )
            continue

        findings.extend(_scan_unicode(text, rel_file))
        suffix = fpath.suffix.lower()
        if suffix == ".py":
            findings.extend(_scan_python_ast(text, rel_file, skill_mode=skill_mode))
        else:
            findings.extend(_scan_text_file(text, rel_file, suffix, skill_mode=skill_mode))

    risk_score = min(100, sum(f["points"] for f in findings))
    if risk_score >= 50:
        status = "BLOCK"
    elif risk_score >= 20:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "risk_score": risk_score,
        "target": str(target),
        "files_scanned": len(files),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-egress static security auditor for agent skills and repos."
    )
    parser.add_argument("target", help="Skill directory or file to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--allow-warn",
        action="store_true",
        help="Exit 0 when verdict is WARN (still exits 2 on BLOCK)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        err = {
            "status": "BLOCK",
            "risk_score": 100,
            "target": str(target),
            "files_scanned": 0,
            "findings": [
                {
                    "file": str(target),
                    "line": 0,
                    "category": "invalid_target",
                    "severity": "CRITICAL",
                    "points": 100,
                    "detail": "Target path does not exist",
                }
            ],
        }
        if args.json:
            print(json.dumps(err, indent=2))
        else:
            print(f"BLOCK: target does not exist: {target}", file=sys.stderr)
        return 2

    result = audit_target(target)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"[{result['status']}] risk_score={result['risk_score']}/100 "
            f"files_scanned={result['files_scanned']} findings={len(result['findings'])}"
        )
        for item in result["findings"]:
            print(
                f"  - {item['severity']} (+{item['points']}) {item['file']}:{item['line']} "
                f"[{item['category']}] {item['detail']}"
            )

    if result["status"] == "BLOCK":
        return 2
    if result["status"] == "WARN":
        return 0 if args.allow_warn else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
