from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "broomship" / "scripts"
DOCTOR_SCRIPT = SCRIPTS_DIR / "skill_doctor.py"
VALIDATE_SCRIPT = SCRIPTS_DIR / "validate_skill.py"
EVALS_SCRIPT = SCRIPTS_DIR / "run_evals.py"


def test_skill_doctor_self_check_grade_a() -> None:
    proc = subprocess.run(
        [sys.executable, str(DOCTOR_SCRIPT), str(REPO_ROOT), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["grade"] == "A"
    assert data["score"] == 100
    assert data["collisions"] == []
    assert data["errors"] == []
    assert data["warnings"] == []


def test_skill_doctor_detects_bloat_and_collision(tmp_path: Path) -> None:
    s1 = tmp_path / ".agents" / "skills" / "alpha-guard"
    s2 = tmp_path / ".agents" / "skills" / "beta-guard"
    s1.mkdir(parents=True)
    s2.mkdir(parents=True)

    shared_desc = (
        "Automated security firewall, vulnerability readiness scanner, hook enforcement, "
        "and evidence collector for codebases and repositories before merge. "
        "Do NOT use for: unrelated database migrations."
    )
    filler = "\n".join(f"Line {i}" for i in range(360))
    (s1 / "SKILL.md").write_text(
        f'---\nname: alpha-guard\ndescription: "{shared_desc}"\nversion: "1.0.0"\nauthor: "t"\ntags: [sec]\n---\n# Alpha\n## One\n## Two\n{filler}\n',
        encoding="utf-8",
    )
    (s2 / "SKILL.md").write_text(
        f'---\nname: beta-guard\ndescription: "{shared_desc}"\nversion: "1.0.0"\nauthor: "t"\ntags: [sec]\n---\n# Beta\n## One\n## Two\n',
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(DOCTOR_SCRIPT), str(tmp_path), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert len(data["collisions"]) >= 1
    assert any("critical bloat" in e for e in data["errors"])


def test_skill_doctor_parses_multiline_yaml_block_scalars_and_quotes(tmp_path: Path) -> None:
    folded = tmp_path / ".agents" / "skills" / "folded-skill"
    literal = tmp_path / ".agents" / "skills" / "literal-skill"
    quoted = tmp_path / ".agents" / "skills" / "quoted-skill"
    for d in (folded, literal, quoted):
        (d / "evals").mkdir(parents=True)
        (d / "evals" / "evals.json").write_text("{}", encoding="utf-8")

    (folded / "SKILL.md").write_text(
        "---\n"
        "name: folded-skill\n"
        "description: >\n"
        "  2D web UI design systems, OKLCH color tokens, Tailwind v4 styling,\n"
        "  accessibility audits, and production frontend redesigns.\n"
        "  Do NOT use for: 3D WebGL/physics (webgl-pro-max) or security/PR hardening (broomship).\n"
        'version: "1.0.0"\n'
        'author: "test"\n'
        "tags: [ui, css]\n"
        "---\n# Folded\n## One\n## Two\n",
        encoding="utf-8",
    )
    (literal / "SKILL.md").write_text(
        "---\n"
        "name: literal-skill\n"
        "description: |-\n"
        "  Three.js r188 WebGPU, R3F scenes, custom GLSL/TSL shaders, camera splines,\n"
        "  and Rapier rigid-body physics for interactive 3D websites.\n"
        "  Do NOT use for: 2D dashboards (poise-ui) or PR hardening (broomship).\n"
        'version: "1.0.0"\n'
        'author: "test"\n'
        "tags:\n"
        "  - webgl\n"
        "  - threejs\n"
        "---\n# Literal\n## One\n## Two\n",
        encoding="utf-8",
    )
    (quoted / "SKILL.md").write_text(
        "---\n"
        "name: quoted-skill\n"
        "description: 'Automated security, hardening, merge-proof, and skill-diagnostics guardian for AI agent repositories using ''strict'' fail-closed gates. Do NOT use for: 2D UI design systems (poise-ui) or 3D WebGL scenes (webgl-pro-max).'\n"
        'version: "1.0.0"\n'
        'author: "test"\n'
        "tags: [security]\n"
        "---\n# Quoted\n## One\n## Two\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(DOCTOR_SCRIPT), str(folded), str(literal), str(quoted), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout)
    assert data["grade"] == "A"
    assert data["errors"] == []
    assert data["collisions"] == []
    by_name = {s["name"]: s for s in data["skills"]}
    assert 120 <= by_name["folded-skill"]["description_chars"] <= 250
    assert 120 <= by_name["literal-skill"]["description_chars"] <= 250
    assert 120 <= by_name["quoted-skill"]["description_chars"] <= 250

    sys.path.insert(0, str(SCRIPTS_DIR))
    import skill_doctor  # type: ignore

    folded_meta, _ = skill_doctor.parse_frontmatter((folded / "SKILL.md").read_text(encoding="utf-8"))
    literal_meta, _ = skill_doctor.parse_frontmatter((literal / "SKILL.md").read_text(encoding="utf-8"))
    quoted_meta, _ = skill_doctor.parse_frontmatter((quoted / "SKILL.md").read_text(encoding="utf-8"))
    assert "\n" not in folded_meta["description"]
    assert "Do NOT use for:" in folded_meta["description"]
    assert literal_meta["description"].count("\n") == 2
    assert "'strict'" in quoted_meta["description"]


def test_validate_skill_and_evals() -> None:
    v = subprocess.run(
        [sys.executable, str(VALIDATE_SCRIPT), str(REPO_ROOT / ".agents" / "skills" / "broomship" / "SKILL.md")],
        capture_output=True,
        text=True,
    )
    assert v.returncode == 0, v.stderr

    ev = subprocess.run(
        [sys.executable, str(EVALS_SCRIPT), str(REPO_ROOT / ".agents" / "skills" / "broomship" / "evals" / "evals.json")],
        capture_output=True,
        text=True,
    )
    assert ev.returncode == 0, ev.stdout + ev.stderr


def test_manifests_assets_gitignore_and_no_legacy_names() -> None:
    expected_manifests = [
        REPO_ROOT / ".agents" / "plugins" / "marketplace.json",
        REPO_ROOT / ".claude-plugin" / "marketplace.json",
        REPO_ROOT / ".claude-plugin" / "plugin.json",
        REPO_ROOT / ".cursor-plugin" / "plugin.json",
        REPO_ROOT / ".codex-plugin" / "plugin.json",
        REPO_ROOT / "gemini-extension.json",
        REPO_ROOT / ".agents" / "skills" / "broomship" / "agents" / "openai.yaml",
    ]
    for path in expected_manifests:
        assert path.is_file(), f"Missing manifest: {path}"

    codex_mp = json.loads((REPO_ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
    cplug = codex_mp["plugins"][0]
    assert cplug["name"] == "broomship"
    assert "skills" not in cplug
    assert cplug["source"] == {"source": "local", "path": "./"}
    assert cplug["policy"]["installation"] == "AVAILABLE"
    assert cplug["policy"]["authentication"] == "ON_INSTALL"
    assert cplug["category"]

    claude_mp = json.loads((REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    assert claude_mp["plugins"][0]["skills"] == ["./.agents/skills/broomship"]

    for plugin_manifest in (
        REPO_ROOT / ".claude-plugin" / "plugin.json",
        REPO_ROOT / ".cursor-plugin" / "plugin.json",
        REPO_ROOT / ".codex-plugin" / "plugin.json",
    ):
        pdata = json.loads(plugin_manifest.read_text(encoding="utf-8"))
        assert isinstance(pdata.get("author"), dict) and pdata["author"].get("name")
        assert pdata["skills"] == "./.agents/skills/broomship"

    claude_plugin = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert claude_plugin["hooks"] == "./hooks/hooks.json"
    assert claude_plugin["commands"] == "./commands"
    assert (REPO_ROOT / "commands" / "broom-me.md").is_file()

    plugin_hooks = json.loads((REPO_ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    p_pre = plugin_hooks["hooks"]["PreToolUse"][0]["hooks"][0]
    assert "${CLAUDE_PLUGIN_ROOT}" in p_pre["command"]
    assert p_pre["timeout"] == 3
    assert p_pre["onFailure"] == "block"
    p_stop = plugin_hooks["hooks"]["Stop"][0]["hooks"][0]
    assert "${CLAUDE_PLUGIN_ROOT}" in p_stop["command"]

    hooks_json = json.loads((REPO_ROOT / ".agents" / "skills" / "broomship" / "assets" / "hooks.json").read_text(encoding="utf-8"))
    pre = hooks_json["hooks"]["PreToolUse"][0]["hooks"][0]
    assert pre["timeout"] == 3
    assert pre["onFailure"] == "block"
    assert "pre_tool_guard.py" in pre["command"]
    assert "python3" in pre["command"] and "python" in pre["command"] and "py -3" in pre["command"]
    stop_cmd = hooks_json["hooks"]["Stop"][0]["hooks"][0]["command"]
    assert "collect_evidence.py --check-gate .broomship/REPORT.md" in stop_cmd

    win_hooks = json.loads((REPO_ROOT / ".agents" / "skills" / "broomship" / "assets" / "hooks.windows.json").read_text(encoding="utf-8"))
    assert "py -3" in win_hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "py -3" in win_hooks["hooks"]["Stop"][0]["hooks"][0]["command"]

    report_tpl = (REPO_ROOT / ".agents" / "skills" / "broomship" / "assets" / "REPORT.template.md").read_text(encoding="utf-8")
    for heading in ("## Harness Health", "## Security Firewall", "## Hardening Scorecard", "## Runtime Proof"):
        assert heading in report_tpl

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert ".agents/" not in gitignore

    for rel in ("assets/social-preview.jpg", "assets/demo-sweep.png"):
        asset = REPO_ROOT / rel
        assert asset.is_file() and asset.stat().st_size > 0, f"Missing or empty {rel}"
    assert (REPO_ROOT / "assets/social-preview.jpg").stat().st_size < 1_000_000
    assert not (REPO_ROOT / "assets/banner.jpg").exists()
    assert not (REPO_ROOT / "agents/openai.yaml").exists()
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "assets/demo-sweep.png" in readme
    assert "img.shields.io" not in readme
    assert "<div" not in readme.lower()
    assert "```mermaid" not in readme.lower()
    for heading in (
        "## Table of Contents",
        "## How it works",
        "## Installation",
        "## The Basic Workflow",
        "## Benchmarks & Proof",
        "## What's Inside",
        "## Philosophy",
        "## Changelog",
        "## Updating",
        "## License",
    ):
        assert heading in readme, f"Missing heading '{heading}' in README.md"

    legacy_a = "craft" + "-ui"
    legacy_b = "ship" + "-guard"
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in {".md", ".json", ".yaml", ".yml", ".py", ".sh", ".ps1"}:
            continue
        if any(part in {".git", "__pycache__", ".pytest_cache"} for part in p.parts):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace").lower()
        assert legacy_a not in txt, f"Stray legacy name found in {p}"
        assert legacy_b not in txt, f"Stray legacy name found in {p}"


def test_installers_copy_only_and_dry_run(tmp_path: Path) -> None:
    install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    install_ps1 = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")

    for banned in ("curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr ", "irm "):
        assert banned not in install_sh.lower()
        assert banned not in install_ps1.lower()

    if (REPO_ROOT / ".git").exists() and shutil.which("git"):
        ls = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-s", "install.sh"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert ls.returncode == 0
        assert ls.stdout.strip().startswith("100755 "), f"install.sh must be 100755 in git: {ls.stdout}"

    if os.name == "nt" and shutil.which("powershell"):
        dry = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(REPO_ROOT / "install.ps1"), "--dry-run"],
            capture_output=True,
            text=True,
        )
        assert dry.returncode == 0, dry.stderr
        assert "DRY-RUN" in dry.stdout

        dest = tmp_path / "copied_skill"
        copy_res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(REPO_ROOT / "install.ps1"), "--target", str(dest)],
            capture_output=True,
            text=True,
        )
        assert copy_res.returncode == 0, copy_res.stderr
        assert (dest / "SKILL.md").is_file()
    elif shutil.which("sh"):
        dry = subprocess.run(
            ["sh", str(REPO_ROOT / "install.sh"), "--dry-run"],
            capture_output=True,
            text=True,
        )
        assert dry.returncode == 0, dry.stderr
        assert "DRY-RUN" in dry.stdout


def test_skill_doctor_flags_banned_colliding_folder_names(tmp_path: Path) -> None:
    banned_dir = tmp_path / ".agents" / "skills" / "slopbroom"
    (banned_dir / "evals").mkdir(parents=True)
    (banned_dir / "evals" / "evals.json").write_text("{}", encoding="utf-8")
    desc = "Duplicate security helper skill that should be flagged by skill doctor immediately. Do NOT use for: 2D UI (poise-ui) or 3D scenes (webgl-pro-max) or general tasks."
    (banned_dir / "SKILL.md").write_text(
        f'---\nname: slopbroom\ndescription: "{desc}"\nversion: "1.0.0"\nauthor: "t"\ntags: [sec]\n---\n# Slop\n## One\n## Two\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(DOCTOR_SCRIPT), str(tmp_path), "--json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["grade"] != "A"
    assert any("banned colliding" in e for e in data["errors"])


def test_skill_doctor_accepts_skills_parent_dir_and_validate_accepts_skill_dir() -> None:
    skills_dir = REPO_ROOT / ".agents" / "skills"
    doc = subprocess.run(
        [sys.executable, str(DOCTOR_SCRIPT), str(skills_dir), "--json"],
        capture_output=True,
        text=True,
    )
    assert doc.returncode == 0, doc.stdout + doc.stderr
    assert json.loads(doc.stdout)["skills_count"] == 1

    val = subprocess.run(
        [sys.executable, str(VALIDATE_SCRIPT), str(skills_dir / "broomship")],
        capture_output=True,
        text=True,
    )
    assert val.returncode == 0, val.stdout + val.stderr


def test_installer_refuses_unsafe_target_dot() -> None:
    if os.name == "nt" and shutil.which("powershell"):
        bad = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(REPO_ROOT / "install.ps1"), "--target", "."],
            capture_output=True,
            text=True,
        )
        assert bad.returncode == 2
