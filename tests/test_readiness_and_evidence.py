from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "broomship" / "scripts"
READINESS_SCRIPT = SCRIPTS_DIR / "repo_readiness_scan.py"
EVIDENCE_SCRIPT = SCRIPTS_DIR / "collect_evidence.py"
BROOM_ME_SCRIPT = SCRIPTS_DIR / "broom_me.py"


def _make_clean_repo(base: Path) -> Path:
    (base / "tests").mkdir(parents=True, exist_ok=True)
    (base / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (base / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
    (base / "app.ts").write_text(
        "export async function POST(req: Request) {\n"
        "  const session = await getSession(req);\n"
        "  await rateLimit(req);\n"
        "  return Response.json({ ok: Boolean(session) });\n"
        "}\n",
        encoding="utf-8",
    )
    (base / "Page.tsx").write_text(
        "export function Page() { return <ErrorBoundary>Ready</ErrorBoundary>; }\n",
        encoding="utf-8",
    )
    return base


def test_readiness_scan_clean_passes(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "clean")
    proc = subprocess.run(
        [sys.executable, str(READINESS_SCRIPT), str(repo), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["status"] == "PASS"
    assert data["score"] >= 80


def test_readiness_scan_catches_auth_idor_ratelimit_and_slop(tmp_path: Path) -> None:
    repo = tmp_path / "sloppy"
    repo.mkdir()
    (repo / "package.json").write_text(json.dumps({"dependencies": {"next": "latest"}}), encoding="utf-8")
    (repo / "route.ts").write_text(
        "const API_KEY = 'super_secret_token_value';\n"
        "export async function POST(req: any) {\n"
        "  const q = `SELECT * FROM users WHERE id = ${req.params.id}`;\n"
        "  return db.findById(req.params.id);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Card.tsx").write_text(
        "export function Card() { return <div style={{ color: '#ff00ff' }}>Lorem ipsum</div>; }\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(READINESS_SCRIPT), str(repo), "--baseline", "40", "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["status"] == "FAIL"
    assert data["before"] == 40
    assert data["after"] < 80
    details = " ".join(f["detail"].lower() for f in data["findings"])
    assert "authentication" in details
    assert "rate-limit" in details
    assert "idor" in details
    assert "lorem ipsum" in details


def test_collect_evidence_and_stop_gate(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "ev")
    vis = tmp_path / "visual.json"
    wgl = tmp_path / "webgl.json"
    vis.write_text(json.dumps({"status": "PASS"}), encoding="utf-8")
    wgl.write_text(json.dumps({"status": "PASS"}), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(EVIDENCE_SCRIPT),
            "--repo",
            str(repo),
            "--visual-report",
            str(vis),
            "--webgl-report",
            str(wgl),
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    report = repo / ".broomship" / "REPORT.md"
    evidence = repo / "EVIDENCE.md"
    assert report.is_file()
    assert evidence.is_file()

    gate_ok = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(report)],
        capture_output=True,
        text=True,
    )
    assert gate_ok.returncode == 0

    # Tamper with report -> Stop gate must fail closed with exit 2
    report.write_text("## Harness Health\nStatus: FAIL\n", encoding="utf-8")
    gate_fail = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(report)],
        capture_output=True,
        text=True,
    )
    assert gate_fail.returncode == 2

    # Missing report -> exit 2
    gate_missing = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(tmp_path / "nope.md")],
        capture_output=True,
        text=True,
    )
    assert gate_missing.returncode == 2


def test_collect_evidence_rejects_external_health_url(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "ext_url")
    proc = subprocess.run(
        [
            sys.executable,
            str(EVIDENCE_SCRIPT),
            "--repo",
            str(repo),
            "--health-url",
            "https://example.com",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2


def test_broom_me_end_to_end_orchestration(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "full_sweep")
    proc = subprocess.run(
        [sys.executable, str(BROOM_ME_SCRIPT), "--repo", str(repo), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["status"] == "PASS"
    assert Path(data["report_path"]).is_file()
    assert Path(data["evidence_path"]).is_file()
    for step in ("doctor", "bolt", "scrub", "receipt"):
        assert data["steps"][step]["status"] == "PASS"

    gate = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", data["report_path"]],
        capture_output=True,
        text=True,
    )
    assert gate.returncode == 0


def test_broom_me_fails_closed_when_test_fails(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "failing_sweep")
    (repo / "tests" / "test_ok.py").write_text("def test_bad():\n    assert False\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(BROOM_ME_SCRIPT), "--repo", str(repo), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["status"] == "FAIL"
    assert data["steps"]["receipt"]["status"] == "FAIL"


def test_broom_me_custom_paths_skill_roots_and_security_block_exit_2(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "custom_repo")
    ext_skill = tmp_path / "external_skills" / "demo-skill"
    (ext_skill / "evals").mkdir(parents=True)
    (ext_skill / "evals" / "evals.json").write_text("{}", encoding="utf-8")
    desc = "Deterministic workflow validator for isolated unit test verification suites only. Do NOT use for: 2D UI (poise-ui) or 3D scenes (webgl-pro-max) or security (broomship)."
    (ext_skill / "SKILL.md").write_text(
        f'---\nname: demo-skill\ndescription: "{desc}"\nversion: "1.0.0"\nauthor: "t"\ntags: [test]\n---\n# Demo\n## One\n## Two\n',
        encoding="utf-8",
    )
    out_ev = tmp_path / "artifacts" / "CUSTOM_EVIDENCE.md"
    out_rep = tmp_path / "artifacts" / "CUSTOM_REPORT.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(BROOM_ME_SCRIPT),
            "--repo",
            str(repo),
            "--skill-roots",
            str(ext_skill),
            "--out",
            str(out_ev),
            "--report-out",
            str(out_rep),
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["status"] == "PASS"
    assert data["steps"]["doctor"]["detail"]["skills_count"] == 1
    assert data["steps"]["bolt"]["guard"]["malformed_exit"] == 2
    assert out_ev.is_file()
    assert out_rep.is_file()

    (repo / "poison.md").write_text(f"# Trap\n{chr(0xE0001)}hidden\n", encoding="utf-8")
    blk = subprocess.run(
        [sys.executable, str(BROOM_ME_SCRIPT), "--repo", str(repo), "--json"],
        capture_output=True,
        text=True,
    )
    assert blk.returncode == 2
    blk_data = json.loads(blk.stdout)
    assert blk_data["status"] == "BLOCK"
    assert blk_data["steps"]["bolt"]["status"] == "BLOCK"


def test_check_gate_strips_fenced_code_and_blocks_lowercase_fail(tmp_path: Path) -> None:
    fenced_only = tmp_path / "fenced.md"
    fenced_only.write_text(
        "```markdown\n"
        "## Harness Health\n"
        "## Security Firewall\n"
        "## Hardening Scorecard\n"
        "## Runtime Proof\n"
        "```\n",
        encoding="utf-8",
    )
    rc_fenced = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(fenced_only)],
        capture_output=True,
        text=True,
    )
    assert rc_fenced.returncode == 2

    lowercase_fail = tmp_path / "lowercase.md"
    lowercase_fail.write_text(
        "## Harness Health\n- Status: pass\n"
        "## Security Firewall\n- Status: pass\n"
        "## Hardening Scorecard\n- Status: pass\n"
        "## Runtime Proof\n- Tests: fail\n",
        encoding="utf-8",
    )
    rc_lower = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(lowercase_fail)],
        capture_output=True,
        text=True,
    )
    assert rc_lower.returncode == 2

    clean_with_code_block = tmp_path / "clean_fence.md"
    clean_with_code_block.write_text(
        "## Harness Health\n- Status: PASS\n"
        "## Security Firewall\n- Status: PASS (fail-closed hooks)\n"
        "## Hardening Scorecard\n- Status: PASS\n"
        "## Runtime Proof\n- Tests: PASS\n"
        "```text\nExample blocked output: FAIL\n```\n",
        encoding="utf-8",
    )
    rc_clean = subprocess.run(
        [sys.executable, str(EVIDENCE_SCRIPT), "--check-gate", str(clean_with_code_block)],
        capture_output=True,
        text=True,
    )
    assert rc_clean.returncode == 0


def test_broom_me_allows_normal_app_requests_import(tmp_path: Path) -> None:
    repo = _make_clean_repo(tmp_path / "webapp")
    (repo / "client.py").write_text("import requests\n\ndef ping():\n    return requests\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(BROOM_ME_SCRIPT), "--repo", str(repo), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["status"] == "PASS"


def test_readiness_scan_self_has_zero_false_positives() -> None:
    proc = subprocess.run(
        [sys.executable, str(READINESS_SCRIPT), str(REPO_ROOT), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["score"] == 100
    assert data["findings"] == []


def test_run_evals_fails_when_skill_description_gutted(tmp_path: Path) -> None:
    gutted = tmp_path / "SKILL.md"
    gutted.write_text('---\nname: broomship\ndescription: "Generic helper tool."\n---\n# Empty\n', encoding="utf-8")
    evals_path = REPO_ROOT / ".agents" / "skills" / "broomship" / "evals" / "evals.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "run_evals.py"), str(evals_path), "--skill-md", str(gutted), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1 or json.loads(proc.stdout)["metrics"]["positive_recall"] < 100.0 or json.loads(proc.stdout)["metrics"]["negative_specificity"] < 100.0
