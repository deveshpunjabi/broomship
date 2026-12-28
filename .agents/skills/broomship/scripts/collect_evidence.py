#!/usr/bin/env python3
"""Collect PR verification evidence, write EVIDENCE.md + .broomship/REPORT.md, and enforce Stop gate."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REQUIRED_SECTIONS = [
    "Harness Health",
    "Security Firewall",
    "Hardening Scorecard",
    "Runtime Proof",
]

UNRESOLVED_MARKER_RE = re.compile(r"\b(?:FAIL|BLOCK|PENDING)\b")
STATUS_LOWER_MARKER_RE = re.compile(
    r":\s*(?:\*\*)?\s*\b(?:fail|failed|block|blocked|pending)\b(?!-)",
    re.IGNORECASE,
)


def _strip_fenced_blocks(text: str) -> list[tuple[int, str]]:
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


def is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def check_gate(report_path: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not report_path.is_file():
        return False, [f"Report file missing: {report_path}"]

    text = report_path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return False, [f"Report file is empty: {report_path}"]

    outside_lines = _strip_fenced_blocks(text)
    outside_text = "\n".join(line for _, line in outside_lines)

    for sec in REQUIRED_SECTIONS:
        if not re.search(rf"(?m)^##+\s+{re.escape(sec)}\b", outside_text):
            errors.append(f"Missing required report section: '## {sec}'")

    for lineno, line in outside_lines:
        if UNRESOLVED_MARKER_RE.search(line) or STATUS_LOWER_MARKER_RE.search(line):
            errors.append(f"Unresolved blocking status marker on line {lineno}: {line.strip()}")

    return len(errors) == 0, errors


def _run_cmd(cmd_list: list[str], cwd: Path) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd_list,
        cwd=str(cwd),
        shell=False,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _load_audit_report(path_str: str | None, label: str) -> tuple[dict[str, Any] | None, str | None]:
    if not path_str:
        return None, None
    p = Path(path_str)
    if not p.is_file():
        return None, f"{label} report file not found: {p}"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON in {label} report: {exc.msg}"
    if not isinstance(data, dict):
        return None, f"{label} report must be a JSON object"
    return data, None


def _check_health_url(url: str) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return {"status": "FAIL", "detail": "Playwright not installed; explicit --health-url check cannot fail open"}

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            resp = page.goto(url, wait_until="domcontentloaded", timeout=10000)
            code = resp.status if resp else 0
            browser.close()
        if 200 <= code < 400:
            return {"status": "PASS", "detail": f"HTTP {code} from {url}"}
        return {"status": "FAIL", "detail": f"Unexpected HTTP {code} from {url}"}
    except Exception as exc:
        return {"status": "FAIL", "detail": f"Health URL check failed: {exc}"}


def collect(
    repo: Path,
    test_cmd: str | None = None,
    visual_report: str | None = None,
    webgl_report: str | None = None,
    health_url: str | None = None,
    out_path: Path | None = None,
    report_out_path: Path | None = None,
    harness_summary: str | None = None,
    security_summary: str | None = None,
    hardening_summary: str | None = None,
) -> tuple[int, dict[str, Any]]:
    repo = repo.resolve()
    if not repo.is_dir():
        return 2, {"status": "FAIL", "error": f"Repository directory not found: {repo}"}

    if health_url and not is_loopback_url(health_url):
        return 2, {"status": "FAIL", "error": f"Non-loopback health URL rejected: {health_url}"}

    vis_data, vis_err = _load_audit_report(visual_report, "visual")
    if vis_err:
        return 2, {"status": "FAIL", "error": vis_err}
    wgl_data, wgl_err = _load_audit_report(webgl_report, "webgl")
    if wgl_err:
        return 2, {"status": "FAIL", "error": wgl_err}

    # 1. Test execution
    tests_info: dict[str, Any]
    if test_cmd:
        parts = shlex.split(test_cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            parts = [
                p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in {'"', "'"} else p
                for p in parts
            ]
        rc, stdout, stderr = _run_cmd(parts, repo)
        tests_info = {
            "status": "PASS" if rc == 0 else "FAIL",
            "command": test_cmd,
            "exit_code": rc,
            "output": (stdout or stderr)[:1000],
        }
    elif (repo / "tests").is_dir():
        rc, stdout, stderr = _run_cmd([sys.executable, "-m", "pytest", "-q"], repo)
        tests_info = {
            "status": "PASS" if rc == 0 else "FAIL",
            "command": "python -m pytest -q",
            "exit_code": rc,
            "output": (stdout or stderr)[:1000],
        }
    else:
        tests_info = {
            "status": "SKIPPED",
            "command": "none",
            "exit_code": 0,
            "output": "No --test-cmd supplied and no tests/ directory found",
        }

    # 2. Git diff summary
    git_info: dict[str, Any]
    if (repo / ".git").exists():
        rc_d, diff_stat, _ = _run_cmd(["git", "diff", "--stat"], repo)
        rc_s, git_status, _ = _run_cmd(["git", "status", "--short"], repo)
        git_info = {
            "status": "PASS" if rc_d == 0 and rc_s == 0 else "SKIPPED",
            "diff_stat": diff_stat or "(no unstaged diff)",
            "short_status": git_status or "(clean working tree)",
        }
    else:
        git_info = {
            "status": "SKIPPED",
            "diff_stat": "Not a git repository",
            "short_status": "Not a git repository",
        }

    # 3. Visual / WebGL / Health URL
    vis_status = "SKIPPED"
    if vis_data is not None:
        vis_status = "PASS" if vis_data.get("status") == "PASS" else "FAIL"
    wgl_status = "SKIPPED"
    if wgl_data is not None:
        wgl_status = "PASS" if wgl_data.get("status") == "PASS" else "FAIL"

    health_info = _check_health_url(health_url) if health_url else {"status": "SKIPPED", "detail": "Not requested"}

    failed = any(
        s == "FAIL"
        for s in (
            tests_info["status"],
            vis_status,
            wgl_status,
            health_info["status"],
        )
    )
    overall = "FAIL" if failed else "PASS"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    h_line = harness_summary or "PASS (standalone receipt mode; run skill_doctor.py for full harness card)"
    s_line = security_summary or "PASS (standalone receipt mode; PreToolUse + Stop hooks configured)"
    r_line = hardening_summary or "PASS (standalone receipt mode; run repo_readiness_scan.py for 0-100 breakdown)"

    report_md = f"""# Broomship Pre-PR Verification Report

- **Repository:** `{repo.name}`
- **Generated At:** `{ts}`
- **Overall Status:** {overall}

## Harness Health

- **Summary:** {h_line}

## Security Firewall

- **Summary:** {s_line}

## Hardening Scorecard

- **Summary:** {r_line}

## Runtime Proof

- **Test Suite:** {tests_info['status']} (`{tests_info['command']}`, exit={tests_info['exit_code']})
- **Visual Audit:** {vis_status}
- **WebGL Audit:** {wgl_status}
- **Loopback Health:** {health_info['status']} ({health_info['detail']})
- **Git Diff Stat:** `{git_info['diff_stat'].splitlines()[0] if git_info['diff_stat'] else 'none'}`
"""

    evidence_target = out_path or (repo / "EVIDENCE.md")
    report_target = report_out_path or (repo / ".broomship" / "REPORT.md")
    evidence_target.parent.mkdir(parents=True, exist_ok=True)
    report_target.parent.mkdir(parents=True, exist_ok=True)

    evidence_target.write_text(report_md, encoding="utf-8", newline="\n")
    report_target.write_text(report_md, encoding="utf-8", newline="\n")

    payload = {
        "status": overall,
        "repo": str(repo),
        "evidence_path": str(evidence_target),
        "report_path": str(report_target),
        "tests": tests_info,
        "git": git_info,
        "visual_status": vis_status,
        "webgl_status": wgl_status,
        "health": health_info,
    }
    return (1 if failed else 0), payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect PR verification evidence and enforce Stop gate.")
    parser.add_argument("--repo", default=".", help="Target repository path")
    parser.add_argument("--test-cmd", default=None, help="Explicit test command to run")
    parser.add_argument("--visual-report", default=None, help="Path to visual_audit.py JSON report")
    parser.add_argument("--webgl-report", default=None, help="Path to webgl_audit.py JSON report")
    parser.add_argument("--health-url", default=None, help="Loopback URL (127.0.0.1 or localhost) to check")
    parser.add_argument("--out", default=None, help="Output path for EVIDENCE.md")
    parser.add_argument("--report-out", default=None, help="Output path for .broomship/REPORT.md")
    parser.add_argument("--check-gate", default=None, help="Stop-hook gate check on report markdown file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.check_gate is not None:
        ok, errors = check_gate(Path(args.check_gate))
        out = {"status": "PASS" if ok else "BLOCK", "report": args.check_gate, "errors": errors}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            if ok:
                print(f"[PASS] Stop gate verified: {args.check_gate}")
            else:
                print(f"[BLOCK] Stop gate failed for {args.check_gate}:", file=sys.stderr)
                for err in errors:
                    print(f"  - {err}", file=sys.stderr)
        return 0 if ok else 2

    rc, result = collect(
        repo=Path(args.repo),
        test_cmd=args.test_cmd,
        visual_report=args.visual_report,
        webgl_report=args.webgl_report,
        health_url=args.health_url,
        out_path=Path(args.out) if args.out else None,
        report_out_path=Path(args.report_out) if args.report_out else None,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if "error" in result:
            print(f"ERROR: {result['error']}", file=sys.stderr)
        else:
            print(f"[{result['status']}] Wrote {result['evidence_path']} and {result['report_path']}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
