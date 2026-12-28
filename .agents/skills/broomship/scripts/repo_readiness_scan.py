#!/usr/bin/env python3
"""4-pass production readiness scanner (Security, Backend/DB, UI Anti-Slop, Launch Hygiene)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".next",
    "dist",
    "build",
    ".broomship",
}

SECRET_LITERAL_RE = re.compile(
    r"""(?:\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b|(?:API_KEY|SECRET_KEY|JWT_SECRET|DB_PASSWORD|PRIVATE_KEY)\s*=\s*['"][^'"\n]{8,}['"])"""
)
ENV_USAGE_RE = re.compile(r"\b(?:process\.env|os\.environ|os\.getenv)\b")
UNSAFE_SINK_RE = re.compile(
    r"\b(?:eval|exec)\s*\(|dangerouslySetInnerHTML|subprocess\.[a-zA-Z_]+\([^\n]*shell\s*=\s*True"
)
SQL_INTERP_RE = re.compile(
    r"""(?:f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{|['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{)""",
    re.IGNORECASE,
)
BARE_EXCEPT_RE = re.compile(r"^\s*except\s*:\s*(?:#.*)?$")
LOOP_HEADER_RE = re.compile(r"^\s*(?:for\b|while\b)|\.map\s*\(")
DB_CALL_RE = re.compile(
    r"(?:\.(?:query|execute|findOne|findUnique|findMany|findById|findFirst|fetchall|fetchone)\s*\("
    r"|\b(?:db|prisma|sql|cursor|conn|collection|model|models|repo|repository|mongoose|knex|sequelize)\.[a-zA-Z_]*(?:find|select|fetch|get)\s*\()"
)
MUTATING_ROUTE_RE = re.compile(
    r"""(?:(?:app|router)\.(?:post|put|patch|delete)\s*\(|@(?:app|router)\.(?:post|put|patch|delete)\s*\(|export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b)""",
    re.IGNORECASE,
)
AUTH_GUARD_RE = re.compile(
    r"\b(?:auth|requireAuth|getSession|current_user|verifyToken|jwt|Depends\s*\(|session)\b",
    re.IGNORECASE,
)
RATE_LIMIT_RE = re.compile(
    r"\b(?:rateLimit|ratelimit|limiter|throttle|SlowAPI|Ratelimit)\b",
    re.IGNORECASE,
)
IDOR_PARAM_RE = re.compile(
    r"""(?:req\.params\.id\b|params\.id\b|request\.args\.get\(\s*['"]id['"])"""
)
IDOR_DB_RE = re.compile(r"\b(?:findById|findUnique|findOne|WHERE\s+id\s*=)\b", re.IGNORECASE)
OWNER_SCOPE_RE = re.compile(
    r"\b(?:userId|user_id|ownerId|owner_id|session|orgId|tenantId|current_user)\b"
)
HEX_COLOR_RE = re.compile(
    r"""(?:color|background(?:-color)?|border(?:-color)?|fill|stroke)\s*:\s*['"]?#[0-9a-fA-F]{3,8}\b"""
)
LOREM_RE = re.compile(r"\blorem\s+ipsum\b", re.IGNORECASE)
UI_STATE_RE = re.compile(r"\b(?:ErrorBoundary|Skeleton|isLoading|loading|empty)\b", re.IGNORECASE)


def _iter_files(repo: Path) -> list[Path]:
    files: list[Path] = []
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        files.append(p)
    return files


def scan_repo(repo_path: Path, baseline: int | None = None, threshold: int = 80) -> dict[str, Any]:
    repo = repo_path.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository directory not found: {repo_path}")

    files = _iter_files(repo)
    scores = {
        "security": 25,
        "backend_db": 25,
        "ui_anti_slop": 25,
        "launch_hygiene": 25,
    }
    findings: list[dict[str, Any]] = []

    def add_finding(pass_name: str, severity: str, points: int, rel: str, line: int, detail: str) -> None:
        scores[pass_name] = max(0, scores[pass_name] - points)
        findings.append(
            {
                "pass": pass_name,
                "severity": severity,
                "points": points,
                "file": rel,
                "line": line,
                "detail": detail,
            }
        )

    uses_env = False
    has_env_example = (repo / ".env.example").exists() or (repo / ".env.sample").exists()
    has_env_file = (repo / ".env").exists()

    code_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    ui_exts = {".tsx", ".jsx", ".css", ".html"}
    ui_files_seen = 0
    ui_states_seen = False

    backend_mutating_routes: list[tuple[str, int, str]] = []
    repo_has_rate_limit = False

    for fpath in files:
        rel = fpath.relative_to(repo).as_posix()
        in_tests = (
            rel.startswith(("tests/", "benchmarks/"))
            or "/tests/" in rel
            or "/benchmarks/" in rel
            or ".test." in rel
            or ".spec." in rel
        )
        suffix = fpath.suffix.lower()

        if suffix in code_exts or suffix in ui_exts or fpath.name in {"package.json", "requirements.txt"}:
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        else:
            continue

        if RATE_LIMIT_RE.search(text):
            repo_has_rate_limit = True

        if fpath.name == "package.json":
            try:
                pkg = json.loads(text)
                for sec in ("dependencies", "devDependencies"):
                    deps = pkg.get(sec, {})
                    if isinstance(deps, dict):
                        for dep_name, ver in deps.items():
                            if str(ver).strip() in {"*", "latest"}:
                                add_finding(
                                    "launch_hygiene",
                                    "MEDIUM",
                                    5,
                                    rel,
                                    1,
                                    f"Unpinned dependency version '{ver}' for {dep_name}",
                                )
            except json.JSONDecodeError:
                add_finding("launch_hygiene", "HIGH", 10, rel, 1, "Invalid package.json")
            continue

        if fpath.name == "requirements.txt":
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if not any(op in stripped for op in ("==", ">=", "<=", "~=", "!=")):
                    add_finding(
                        "launch_hygiene",
                        "MEDIUM",
                        4,
                        rel,
                        lineno,
                        f"Unpinned Python requirement: {stripped}",
                    )
            continue

        if in_tests:
            continue

        lines = text.splitlines()
        if ENV_USAGE_RE.search(text):
            uses_env = True

        for lineno, line in enumerate(lines, start=1):
            if SECRET_LITERAL_RE.search(line):
                add_finding(
                    "security",
                    "CRITICAL",
                    15,
                    rel,
                    lineno,
                    "Hardcoded secret or API key literal detected",
                )
            if UNSAFE_SINK_RE.search(line) and "audit_skill_security" not in rel and "repo_readiness_scan" not in rel:
                add_finding(
                    "security",
                    "HIGH",
                    10,
                    rel,
                    lineno,
                    "Unsafe dynamic execution or raw HTML sink detected",
                )

        if suffix in code_exts:
            for lineno, line in enumerate(lines, start=1):
                if SQL_INTERP_RE.search(line):
                    add_finding(
                        "backend_db",
                        "CRITICAL",
                        12,
                        rel,
                        lineno,
                        "SQL string interpolation detected (use parameterized queries)",
                    )
                if suffix == ".py" and BARE_EXCEPT_RE.match(line):
                    add_finding(
                        "backend_db",
                        "MEDIUM",
                        5,
                        rel,
                        lineno,
                        "Bare except: swallows errors silently",
                    )
                if MUTATING_ROUTE_RE.search(line):
                    backend_mutating_routes.append((rel, lineno, text))

            for idx, line in enumerate(lines):
                if LOOP_HEADER_RE.search(line):
                    window = "\n".join(lines[idx : idx + 6])
                    if DB_CALL_RE.search(window):
                        add_finding(
                            "backend_db",
                            "MEDIUM",
                            8,
                            rel,
                            idx + 1,
                            "Potential N+1 DB query inside loop",
                        )
                        break

            if IDOR_PARAM_RE.search(text) and IDOR_DB_RE.search(text) and not OWNER_SCOPE_RE.search(text):
                add_finding(
                    "backend_db",
                    "HIGH",
                    10,
                    rel,
                    1,
                    "Potential IDOR: request ID lookup without user/owner/tenant scoping",
                )

        if suffix in ui_exts:
            ui_files_seen += 1
            if UI_STATE_RE.search(text):
                ui_states_seen = True
            for lineno, line in enumerate(lines, start=1):
                if HEX_COLOR_RE.search(line):
                    add_finding(
                        "ui_anti_slop",
                        "MEDIUM",
                        4,
                        rel,
                        lineno,
                        "Hardcoded hex color in UI component/stylesheet (use design tokens)",
                    )
                if LOREM_RE.search(line):
                    add_finding(
                        "ui_anti_slop",
                        "HIGH",
                        8,
                        rel,
                        lineno,
                        "Placeholder lorem ipsum copy detected",
                    )

    if (has_env_file or uses_env) and not has_env_example:
        add_finding(
            "security",
            "MEDIUM",
            8,
            ".env.example",
            1,
            "Environment variables used without .env.example template",
        )

    for rel, lineno, route_text in backend_mutating_routes:
        if not AUTH_GUARD_RE.search(route_text):
            add_finding(
                "backend_db",
                "HIGH",
                10,
                rel,
                lineno,
                "Mutating API route lacks authentication/session guard",
            )
        if not repo_has_rate_limit and not RATE_LIMIT_RE.search(route_text):
            add_finding(
                "backend_db",
                "MEDIUM",
                6,
                rel,
                lineno,
                "Mutating API route lacks rate-limit protection",
            )

    if ui_files_seen > 0 and not ui_states_seen:
        add_finding(
            "ui_anti_slop",
            "MEDIUM",
            6,
            "ui",
            1,
            "UI components missing ErrorBoundary, loading skeleton, or empty state handling",
        )

    has_tests = any(
        (p.relative_to(repo).as_posix().startswith("tests/") or ".test." in p.name or ".spec." in p.name)
        for p in files
    )
    if not has_tests:
        add_finding(
            "launch_hygiene",
            "HIGH",
            12,
            "tests",
            1,
            "No automated test suite found under tests/ or *.test.*/*.spec.*",
        )

    total = sum(scores.values())
    status = "PASS" if total >= threshold else "FAIL"
    return {
        "status": status,
        "score": total,
        "before": baseline,
        "after": total,
        "threshold": threshold,
        "passes": scores,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="4-pass production readiness scanner.")
    parser.add_argument("repo_path", help="Target repository directory")
    parser.add_argument("--baseline", type=int, default=None, help="Previous score for Before -> After comparison")
    parser.add_argument("--threshold", type=int, default=80, help="Passing score threshold (default: 80)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    repo = Path(args.repo_path)
    if not repo.is_dir():
        if args.json:
            print(json.dumps({"status": "FAIL", "score": 0, "error": f"Directory not found: {repo}"}))
        else:
            print(f"ERROR: Directory not found: {repo}", file=sys.stderr)
        return 2

    result = scan_repo(repo, baseline=args.baseline, threshold=args.threshold)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        delta = f"{result['before']} -> {result['after']}" if result["before"] is not None else str(result["after"])
        print(f"[{result['status']}] readiness={delta}/100 passes={result['passes']}")
        for item in result["findings"]:
            print(f"  - [{item['pass']}] {item['severity']} (-{item['points']}) {item['file']}:{item['line']} {item['detail']}")

    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
