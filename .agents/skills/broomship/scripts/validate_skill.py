#!/usr/bin/env python3
"""Validate SKILL.md structure, links, references, assets, commands, Unicode hygiene, and zero-egress scripts."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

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
OPTIONAL_CI_SCRIPTS = {"validate_skill.py", "run_evals.py"}

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
BACKTICK_PATH_RE = re.compile(r"`((?:references|scripts|assets|commands)/[^`\s]+)`")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], int]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, 0
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, 0

    meta: dict[str, Any] = {}
    fm_lines = lines[1:end_idx]
    i = 0
    current_key: str | None = None
    in_metadata = False
    current_meta_sub: str | None = None

    while i < len(fm_lines):
        raw = fm_lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        if raw[0].isspace() and in_metadata:
            if stripped.startswith("- ") and current_meta_sub:
                val = _unquote(stripped[2:])
                md = meta.setdefault("metadata", {})
                existing = md.get(current_meta_sub)
                if isinstance(existing, list):
                    existing.append(val)
                else:
                    md[current_meta_sub] = [val]
                i += 1
                continue
            if ":" in stripped:
                skey, sval = stripped.split(":", 1)
                skey = skey.strip()
                sval = sval.strip()
                current_meta_sub = skey
                md = meta.setdefault("metadata", {})
                if not sval:
                    md[skey] = []
                elif sval.startswith("[") and sval.endswith("]"):
                    md[skey] = [_unquote(v) for v in sval[1:-1].split(",") if v.strip()]
                else:
                    md[skey] = _unquote(sval)
                i += 1
                continue

        if stripped.startswith("- ") and current_key:
            val = _unquote(stripped[2:])
            existing = meta.get(current_key)
            if isinstance(existing, list):
                existing.append(val)
            else:
                meta[current_key] = [val]
            i += 1
            continue

        if ":" in raw and not raw[0].isspace():
            key, val = raw.split(":", 1)
            key = key.strip()
            val = val.strip()
            current_key = key
            in_metadata = (key == "metadata" and not val)
            current_meta_sub = None
            if in_metadata:
                meta.setdefault("metadata", {})
                i += 1
                continue

            if val in {">", ">-", ">+", "|", "|-", "|+"}:
                is_folded = val.startswith(">")
                block_lines: list[str] = []
                i += 1
                base_indent: int | None = None
                while i < len(fm_lines):
                    braw = fm_lines[i]
                    if not braw.strip():
                        block_lines.append("")
                        i += 1
                        continue
                    if not braw[0].isspace():
                        break
                    indent = len(braw) - len(braw.lstrip())
                    if base_indent is None:
                        base_indent = indent
                    block_lines.append(braw[min(indent, base_indent):])
                    i += 1

                while block_lines and block_lines[-1] == "":
                    block_lines.pop()

                if is_folded:
                    paragraphs: list[str] = []
                    buf: list[str] = []
                    for bl in block_lines:
                        if bl == "":
                            if buf:
                                paragraphs.append(" ".join(buf))
                                buf = []
                            else:
                                paragraphs.append("")
                        else:
                            buf.append(bl.strip())
                    if buf:
                        paragraphs.append(" ".join(buf))
                    meta[key] = "\n".join(paragraphs)
                else:
                    meta[key] = "\n".join(block_lines)
                continue

            if not val:
                meta[key] = []
            elif val.startswith("[") and val.endswith("]"):
                meta[key] = [_unquote(v) for v in val[1:-1].split(",") if v.strip()]
            else:
                meta[key] = _unquote(val)
            i += 1
            continue

        if raw[0].isspace() and current_key and isinstance(meta.get(current_key), str):
            meta[current_key] = f"{meta[current_key]} {stripped}".strip()
        i += 1

    if isinstance(meta.get("metadata"), dict):
        for mk, mv in meta["metadata"].items():
            if mk not in meta and mv:
                meta[mk] = mv

    return meta, end_idx + 1

def _check_text_hygiene(text: str, rel: str) -> list[str]:
    errs: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for ch in line:
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                errs.append(f"{rel}:{lineno}: Unicode Tag character U+{cp:04X} forbidden")
                break
            if 0x200B <= cp <= 0x200F or cp in {0x2060, 0xFEFF} or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
                errs.append(f"{rel}:{lineno}: Invisible/bidi character U+{cp:04X} forbidden")
                break
    if not rel.endswith(".py") and HTML_COMMENT_RE.search(text):
        errs.append(f"{rel}: Hidden HTML comment forbidden")
    return errs


def _is_egress_mod(mod: str) -> bool:
    return mod == "urllib" or mod in EGRESS_MODULES or any(
        mod.startswith(m + ".") for m in EGRESS_MODULES
    )


_SENSITIVE_ATTR_OWNERS = {"builtins", "__builtins__", "importlib", "os", "subprocess"}
_DANGEROUS_ATTRS = {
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
_SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_output", "check_call"}
_EGRESS_BINS = {"curl", "wget", "nc", "netcat", "ncat", "ssh", "scp", "sftp", "ftp", "telnet"}


def _resolve_str_expr(node: ast.AST | None, string_vars: dict[str, str], depth: int = 0) -> str | None:
    if node is None or depth > 6:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return string_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _resolve_str_expr(node.left, string_vars, depth + 1)
        right = _resolve_str_expr(node.right, string_vars, depth + 1)
        return (left + right) if (left is not None and right is not None) else None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                r = _resolve_str_expr(v.value, string_vars, depth + 1)
                if r is None:
                    return None
                parts.append(r)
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
    if isinstance(node, ast.Name):
        return symbol_aliases.get(node.id, node.id), node.id
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            obj = node.value.id
            resolved_obj = module_aliases.get(obj, symbol_aliases.get(obj, obj))
            return f"{resolved_obj}.{node.attr}", node.attr
        return node.attr, node.attr
    if isinstance(node, ast.Call):
        fn_target, _ = _resolve_callable_target(node.func, module_aliases, symbol_aliases, string_vars)
        if fn_target in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            owner_target, _ = _resolve_callable_target(node.args[0], module_aliases, symbol_aliases, string_vars)
            owner_base = module_aliases.get(owner_target, owner_target).split(".")[0]
            attr_name = _resolve_str_expr(node.args[1], string_vars)
            return (f"{owner_base}.{attr_name}", attr_name) if attr_name else (f"{owner_base}.<dynamic>", "<dynamic>")
    if isinstance(node, ast.Subscript):
        owner_target, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
        key = _resolve_str_expr(node.slice, string_vars)
        if owner_target in {"builtins.__dict__", "__builtins__", "builtins"}:
            return (f"builtins.{key}", key) if key else ("builtins.<dynamic>", "<dynamic>")
    return "", ""


def _check_python_zero_egress(py_path: Path, rel: str) -> list[str]:
    errs: list[str] = []
    text = py_path.read_text(encoding="utf-8", errors="replace")
    errs.extend(_check_text_hygiene(text, rel))
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as exc:
        errs.append(f"{rel}:{exc.lineno}: SyntaxError: {exc.msg}")
        return errs

    module_aliases: dict[str, str] = {"builtins": "builtins", "__builtins__": "builtins"}
    symbol_aliases: dict[str, str] = {}
    string_vars: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".")[0]
                bound = alias.name if alias.asname else alias.name.split(".")[0]
                if alias.asname or asname not in module_aliases:
                    module_aliases[asname] = bound
                if alias.name in EGRESS_MODULES or any(alias.name.startswith(m + ".") for m in EGRESS_MODULES):
                    errs.append(f"{rel}:{node.lineno}: Egress import forbidden: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod in EGRESS_MODULES or any(mod.startswith(m + ".") for m in EGRESS_MODULES):
                errs.append(f"{rel}:{node.lineno}: Egress import forbidden: {mod}")
            elif mod == "urllib":
                for alias in node.names:
                    if alias.name == "request":
                        errs.append(f"{rel}:{node.lineno}: Egress import forbidden: urllib.request")
                    else:
                        asname = alias.asname or alias.name
                        symbol_aliases[asname] = f"{mod}.{alias.name}"
            else:
                for alias in node.names:
                    asname = alias.asname or alias.name
                    symbol_aliases[asname] = f"{mod}.{alias.name}" if mod else alias.name

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            vname = node.targets[0].id
            sval = _resolve_str_expr(node.value, string_vars)
            if sval is not None:
                string_vars[vname] = sval
            else:
                t, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
                if t:
                    symbol_aliases[vname] = t

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if (
                isinstance(node.value, ast.Name)
                and module_aliases.get(node.value.id) == "urllib"
                and node.attr == "request"
            ):
                errs.append(f"{rel}:{node.lineno}: Egress access forbidden: {node.value.id}.request")
        elif isinstance(node, ast.Subscript):
            owner_target, _ = _resolve_callable_target(node.value, module_aliases, symbol_aliases, string_vars)
            key_val = _resolve_str_expr(node.slice, string_vars)
            if owner_target in {"builtins.__dict__", "__builtins__"} or (
                isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id in {"vars", "globals"}
                and key_val in {"__builtins__", "__import__", "eval", "exec", "compile"}
            ):
                errs.append(f"{rel}:{node.lineno}: Obfuscated builtins dict lookup forbidden ({key_val or 'dynamic'})")
        elif isinstance(node, ast.Call):
            target, func_name = _resolve_callable_target(node.func, module_aliases, symbol_aliases, string_vars)

            if target in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                owner_target, _ = _resolve_callable_target(node.args[0], module_aliases, symbol_aliases, string_vars)
                owner_base = module_aliases.get(owner_target, owner_target).split(".")[0]
                attr_val = _resolve_str_expr(node.args[1], string_vars)
                if (owner_base in _SENSITIVE_ATTR_OWNERS and (attr_val is None or attr_val in _DANGEROUS_ATTRS or (owner_base == "subprocess" and attr_val in _SUBPROCESS_FUNCS))) or attr_val in _DANGEROUS_ATTRS:
                    errs.append(f"{rel}:{node.lineno}: Dynamic getattr({owner_base}, {attr_val or '<dynamic>'}) forbidden")

            if target in UNSAFE_BUILTINS or target in {f"builtins.{b}" for b in UNSAFE_BUILTINS} or target == "builtins.<dynamic>":
                errs.append(f"{rel}:{node.lineno}: Unsafe builtin forbidden: {target}()")
            elif target in {"os.system", "os.popen"}:
                errs.append(f"{rel}:{node.lineno}: Unsafe shell call forbidden: {target}()")
            elif target in {"importlib.import_module", "importlib.__import__"}:
                mod_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)
                mod_str = _resolve_str_expr(mod_arg, string_vars)
                if mod_str is not None:
                    if _is_egress_mod(mod_str):
                        errs.append(f"{rel}:{node.lineno}: Egress import forbidden via importlib: {mod_str}")
                else:
                    errs.append(f"{rel}:{node.lineno}: Dynamic importlib.import_module() forbidden")

            if (target.startswith("subprocess.") or func_name in _SUBPROCESS_FUNCS) and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, (ast.List, ast.Tuple)) and arg0.elts:
                    first = _resolve_str_expr(arg0.elts[0], string_vars)
                    if first and Path(first).name.lower().removesuffix(".exe") in _EGRESS_BINS:
                        errs.append(f"{rel}:{node.lineno}: Egress subprocess binary forbidden: {first}")

            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    errs.append(f"{rel}:{node.lineno}: shell=True invocation forbidden on {target or func_name}()")
    return errs

def validate_skill(filepath: str, max_lines: int | None = None) -> list[str]:
    raw_path = Path(filepath).resolve()
    skill_path = (raw_path / "SKILL.md") if raw_path.is_dir() else raw_path
    if not skill_path.is_file():
        return [f"SKILL.md not found: {filepath}"]

    skill_dir = skill_path.parent
    text = skill_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    errors: list[str] = []

    meta, body_start = _parse_frontmatter(text)
    if body_start == 0:
        errors.append("Missing or unclosed YAML frontmatter (---)")

    for key in ("name", "description", "version", "author", "tags"):
        if key not in meta or not meta[key]:
            errors.append(f"Missing required frontmatter key: {key}")

    name = str(meta.get("name", ""))
    effective_max = max_lines
    if effective_max is None:
        effective_max = 250 if name == "broomship" else 280

    if len(lines) > effective_max:
        errors.append(f"SKILL.md exceeds max lines ({len(lines)} > {effective_max})")

    desc = str(meta.get("description", ""))
    if not (120 <= len(desc) <= 250):
        errors.append(f"description length {len(desc)} must be 120-250 chars inclusive")
    if "Do NOT use for:" not in desc:
        errors.append("description must include 'Do NOT use for:' negative boundary")

    # Heading checks outside fenced code blocks
    h1_count = 0
    h2_count = 0
    in_fence = False
    fence_marker = ""
    for line in lines[body_start:]:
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
        if in_fence:
            continue
        if line.startswith("# "):
            h1_count += 1
        elif line.startswith("## "):
            h2_count += 1

    if h1_count != 1:
        errors.append(f"Expected exactly 1 H1 heading outside code fences, found {h1_count}")
    if h2_count < 2:
        errors.append(f"Expected >= 2 H2 headings outside code fences, found {h2_count}")

    errors.extend(_check_text_hygiene(text, "SKILL.md"))

    # Link resolution
    for target in LINK_RE.findall(text) + BACKTICK_PATH_RE.findall(text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = target.split("#", 1)[0]
        resolved = (skill_dir / clean).resolve()
        try:
            resolved.relative_to(skill_dir)
        except ValueError:
            errors.append(f"Relative path escapes skill dir: {target}")
            continue
        if not resolved.exists():
            errors.append(f"Broken relative reference: {target}")

    # Recursive references/**/*.md
    refs_dir = skill_dir / "references"
    if refs_dir.is_dir():
        for ref_file in sorted(refs_dir.rglob("*.md")):
            rel_posix = ref_file.relative_to(skill_dir).as_posix()
            if rel_posix not in text:
                errors.append(f"Reference file not mentioned in SKILL.md: {rel_posix}")
            errors.extend(_check_text_hygiene(ref_file.read_text(encoding="utf-8", errors="replace"), rel_posix))

    # Assets directory support
    assets_dir = skill_dir / "assets"
    if assets_dir.is_dir():
        for asset_file in sorted(assets_dir.rglob("*")):
            if not asset_file.is_file():
                continue
            rel_posix = asset_file.relative_to(skill_dir).as_posix()
            if rel_posix not in text:
                errors.append(f"Asset file not mentioned in SKILL.md: {rel_posix}")
            if asset_file.suffix.lower() in {".md", ".json", ".yaml", ".yml", ".svg"}:
                errors.extend(_check_text_hygiene(asset_file.read_text(encoding="utf-8", errors="replace"), rel_posix))

    # Commands directory support
    cmds_dir = skill_dir / "commands"
    if cmds_dir.is_dir():
        for cmd_file in sorted(cmds_dir.rglob("*.md")):
            rel_posix = cmd_file.relative_to(skill_dir).as_posix()
            if rel_posix not in text:
                errors.append(f"Command file not mentioned in SKILL.md: {rel_posix}")
            errors.extend(_check_text_hygiene(cmd_file.read_text(encoding="utf-8", errors="replace"), rel_posix))

    # Scripts inside skill dir
    scripts_dir = skill_dir / "scripts"
    if scripts_dir.is_dir():
        for py_file in sorted(scripts_dir.glob("*.py")):
            rel_posix = py_file.relative_to(skill_dir).as_posix()
            if py_file.name not in OPTIONAL_CI_SCRIPTS and rel_posix not in text:
                errors.append(f"Workflow script not mentioned in SKILL.md: {rel_posix}")
            errors.extend(_check_python_zero_egress(py_file, rel_posix))

    # Check repo-root scripts/ shims if this skill sits at <repo>/.agents/skills/<name>/SKILL.md
    if skill_dir.parent.name == "skills" and skill_dir.parent.parent.name == ".agents":
        repo_root = skill_dir.parent.parent.parent
        root_scripts = repo_root / "scripts"
        if root_scripts.is_dir():
            for py_file in sorted(root_scripts.glob("*.py")):
                errors.extend(_check_python_zero_egress(py_file, f"scripts/{py_file.name}"))

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate AAIF SKILL.md and skill resources.")
    parser.add_argument("skill_md", help="Path to SKILL.md")
    parser.add_argument("--max-lines", type=int, default=None, help="Override SKILL.md max line limit")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    errors = validate_skill(args.skill_md, max_lines=args.max_lines)
    if args.json:
        print(json.dumps({"status": "PASS" if not errors else "FAIL", "errors": errors}, indent=2))
    else:
        if errors:
            print("FAIL:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
        else:
            print(f"PASS: {args.skill_md}")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
