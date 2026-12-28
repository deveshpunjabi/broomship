#!/usr/bin/env python3
"""/broom-me top-level orchestrator: doctor -> bolt -> scrub -> receipt + Stop gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_skill_security  # noqa: E402
import collect_evidence  # noqa: E402
import repo_readiness_scan  # noqa: E402
import skill_doctor  # noqa: E402


def _self_check_guard() -> dict[str, Any]:
    """Verify PreToolUse guard fails closed via subprocess with exit 2 on malformed input and secret reads."""
    guard_script = str(SCRIPT_DIR / "pre_tool_guard.py")
    bad_proc = subprocess.run(
        [sys.executable, guard_script],
        input="{bad",
        shell=False,
        capture_output=True,
        text=True,
    )
    empty_obj_proc = subprocess.run(
        [sys.executable, guard_script],
        input="{}",
        shell=False,
        capture_output=True,
        text=True,
    )
    secret_proc = subprocess.run(
        [sys.executable, guard_script],
        input=json.dumps({"tool_name": "Read", "tool_input": {"file_path": ".env"}}),
        shell=False,
        capture_output=True,
        text=True,
    )
    safe_proc = subprocess.run(
        [sys.executable, guard_script],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}}),
        shell=False,
        capture_output=True,
        text=True,
    )
    passed = (
        (bad_proc.returncode == 2)
        and (empty_obj_proc.returncode == 2)
        and (secret_proc.returncode == 2)
        and (safe_proc.returncode == 0)
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "malformed_exit": bad_proc.returncode,
        "empty_object_exit": empty_obj_proc.returncode,
        "secret_exit": secret_proc.returncode,
        "safe_exit": safe_proc.returncode,
    }


def run_broom_me(
    repo: Path,
    skill_roots: list[Path] | None = None,
    test_cmd: str | None = None,
    threshold: int = 80,
    baseline: int | None = None,
    visual_report: str | None = None,
    webgl_report: str | None = None,
    health_url: str | None = None,
    out_path: Path | None = None,
    report_out_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    repo_resolved = repo.resolve()
    if not repo_resolved.is_dir():
        return 2, {"status": "BLOCK", "error": f"Repository directory not found: {repo}"}

    # Stage 1: doctor
    doctor_inputs = [Path(p).resolve() for p in skill_roots] if skill_roots else [repo_resolved]
    discovered = skill_doctor.discover_skills(doctor_inputs)
    if discovered:
        doctor_res = skill_doctor.inspect_suite(doctor_inputs)
        doctor_ok = (
            doctor_res["grade"] in {"A", "B"}
            and not doctor_res["errors"]
            and not doctor_res["collisions"]
        )
        harness_summary = (
            f"{'PASS' if doctor_ok else 'FAIL'} — Grade {doctor_res['grade']} "
            f"({doctor_res['score']}/100), collisions={len(doctor_res['collisions'])}"
        )
    elif skill_roots:
        doctor_res = {
            "grade": "F",
            "score": 0,
            "skills_count": 0,
            "collisions": [],
            "errors": ["No skills found under specified --skill-roots"],
        }
        doctor_ok = False
        harness_summary = "FAIL — no skills found under --skill-roots"
    else:
        doctor_res = {
            "grade": "A",
            "score": 100,
            "skills_count": 0,
            "collisions": [],
            "errors": [],
            "skipped": True,
        }
        doctor_ok = True
        harness_summary = "PASS (no local skill harness directory; skipped cleanly)"

    # Stage 2: bolt (strict zero-egress on skill dirs; universal threat scan on app repo + guard self-check)
    merged_findings: list[dict[str, Any]] = []
    files_scanned = 0
    skill_dirs_to_audit = [p.parent for p in discovered]
    for sdir in skill_dirs_to_audit:
        sres = audit_skill_security.audit_target(sdir, skill_mode=True)
        files_scanned += sres["files_scanned"]
        merged_findings.extend(sres["findings"])

    repo_res = audit_skill_security.audit_target(repo_resolved, skill_mode=False)
    files_scanned += repo_res["files_scanned"]
    seen_keys = {(f["file"], f["line"], f["category"]) for f in merged_findings}
    for f in repo_res["findings"]:
        key = (f["file"], f["line"], f["category"])
        if key not in seen_keys:
            seen_keys.add(key)
            merged_findings.append(f)

    risk_score = min(100, sum(f["points"] for f in merged_findings))
    audit_status = "BLOCK" if risk_score >= 50 else ("WARN" if risk_score >= 20 else "PASS")
    audit_res = {
        "status": audit_status,
        "risk_score": risk_score,
        "target": str(repo_resolved),
        "skill_dirs_audited": [str(d) for d in skill_dirs_to_audit],
        "files_scanned": files_scanned,
        "findings": merged_findings,
    }
    guard_res = _self_check_guard()
    bolt_ok = (audit_res["status"] == "PASS") and (guard_res["status"] == "PASS")
    security_summary = (
        f"{'PASS' if bolt_ok else 'BLOCK'} — audit={audit_res['status']} "
        f"(risk_score={audit_res['risk_score']}/100, files={audit_res['files_scanned']}), "
        f"guard_self_check={guard_res['status']}"
    )

    # Stage 3: scrub (4-pass readiness)
    scrub_res = repo_readiness_scan.scan_repo(repo_resolved, baseline=baseline, threshold=threshold)
    scrub_ok = scrub_res["status"] == "PASS"
    delta = (
        f"{scrub_res['before']} -> {scrub_res['after']}"
        if scrub_res["before"] is not None
        else str(scrub_res["after"])
    )
    passes = scrub_res["passes"]
    hardening_summary = (
        f"{scrub_res['status']} — score={delta}/100 "
        f"(Security {passes['security']}/25, Backend/DB {passes['backend_db']}/25, "
        f"UI {passes['ui_anti_slop']}/25, Launch {passes['launch_hygiene']}/25)"
    )

    # Stage 4: receipt (evidence + report + Stop gate)
    ev_rc, ev_res = collect_evidence.collect(
        repo=repo_resolved,
        test_cmd=test_cmd,
        visual_report=visual_report,
        webgl_report=webgl_report,
        health_url=health_url,
        out_path=out_path,
        report_out_path=report_out_path,
        harness_summary=harness_summary,
        security_summary=security_summary,
        hardening_summary=hardening_summary,
    )
    if ev_rc == 2:
        return 2, {"status": "BLOCK", "error": ev_res.get("error", "Evidence collection blocked")}

    report_path = Path(ev_res["report_path"])
    gate_ok, gate_errors = collect_evidence.check_gate(report_path)
    receipt_ok = (ev_rc == 0) and gate_ok

    blocked = (not bolt_ok) or (ev_rc == 0 and not gate_ok)
    if blocked:
        overall_status = "BLOCK"
        exit_code = 2
    elif not (doctor_ok and scrub_ok and receipt_ok):
        overall_status = "FAIL"
        exit_code = 1
    else:
        overall_status = "PASS"
        exit_code = 0

    steps = {
        "doctor": {"status": "PASS" if doctor_ok else "FAIL", "detail": doctor_res},
        "bolt": {"status": "PASS" if bolt_ok else "BLOCK", "audit": audit_res, "guard": guard_res},
        "scrub": {"status": "PASS" if scrub_ok else "FAIL", "detail": scrub_res},
        "receipt": {
            "status": "PASS" if receipt_ok else ("FAIL" if ev_rc != 0 else "BLOCK"),
            "evidence": ev_res,
            "gate_errors": gate_errors,
        },
    }
    result = {
        "status": overall_status,
        "repo": str(repo_resolved),
        "report_path": str(report_path),
        "evidence_path": ev_res["evidence_path"],
        "steps": steps,
        "stages": steps,
    }
    return exit_code, result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run full /broom-me sweep (doctor -> bolt -> scrub -> receipt).")
    parser.add_argument("--repo", default=".", help="Target repository directory")
    parser.add_argument("--skill-roots", nargs="+", default=None, help="Explicit skill roots for skill_doctor")
    parser.add_argument("--test-cmd", default=None, help="Explicit test command")
    parser.add_argument("--threshold", type=int, default=80, help="Readiness score threshold (default: 80)")
    parser.add_argument("--baseline", type=int, default=None, help="Previous readiness score")
    parser.add_argument("--visual-report", default=None, help="Path to visual_audit.py JSON report")
    parser.add_argument("--webgl-report", default=None, help="Path to webgl_audit.py JSON report")
    parser.add_argument("--health-url", default=None, help="Loopback URL (127.0.0.1 or localhost) to verify")
    parser.add_argument("--out", default=None, help="Output path for EVIDENCE.md")
    parser.add_argument("--report-out", default=None, help="Output path for .broomship/REPORT.md")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    rc, result = run_broom_me(
        repo=Path(args.repo),
        skill_roots=[Path(p) for p in args.skill_roots] if args.skill_roots else None,
        test_cmd=args.test_cmd,
        threshold=args.threshold,
        baseline=args.baseline,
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
            print(f"/broom-me [{result['status']}] -> {result['report_path']}")
            for step_name, step_data in result["steps"].items():
                print(f"  - {step_name}: {step_data['status']}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
