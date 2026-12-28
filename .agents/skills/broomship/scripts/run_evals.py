#!/usr/bin/env python3
"""
Description-driven eval runner for broomship.
Reads the live SKILL.md frontmatter (name, description, Do NOT use for:, metadata.tags)
and scores positive/negative prompts directly against SKILL.md without hardcoded keyword tables.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

MIN_POSITIVE_EVALS = 5
MIN_NEGATIVE_EVALS = 5
TRIGGER_THRESHOLD = 2.0

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "do", "for", "from", "in",
    "into", "is", "it", "not", "of", "on", "or", "our", "that", "the", "their",
    "this", "to", "use", "using", "via", "when", "with", "build", "create",
    "design", "make", "write", "run", "based", "only", "new", "mode", "all",
    "any", "check", "system", "web", "app", "site", "code", "file",
}


def _stem(tok: str) -> str:
    t = tok.lower().strip("._-")
    if len(t) <= 3:
        return t
    if t.endswith("ing") and len(t) > 5:
        return t[:-3]
    if t.endswith("ies") and len(t) > 4:
        return t[:-3] + "y"
    if t.endswith("es") and len(t) > 4 and not t.endswith(("ses", "xes", "zes")):
        return t[:-1]
    if t.endswith("s") and not t.endswith("ss") and len(t) > 3:
        return t[:-1]
    return t


def _strip_prompt_negations(prompt: str) -> str:
    cleaned = re.sub(r"\bwithout\b(?:(?![;!?]|\.\s|\.$).)+", " ", prompt, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bno\s+[a-z0-9/+-]+(?:\s+(?:or|and)\s+[a-z0-9/+-]+)*", " ", cleaned, flags=re.IGNORECASE)
    return cleaned


def _tokenize(text: str) -> tuple[set[str], set[str]]:
    raw = re.findall(r"/?[a-z0-9][a-z0-9_.-]*", text.lower())
    stems: list[str] = []
    for tok in raw:
        parts = re.split(r"[/\-]", tok)
        if len(parts) > 1:
            whole = _stem(tok)
            if whole and len(whole) >= 2 and whole not in STOPWORDS:
                stems.append(whole)
        for part in parts:
            s = _stem(part)
            if s and len(s) >= 2 and s not in STOPWORDS:
                stems.append(s)
    unigrams = set(stems)
    bigrams = {f"{stems[i]} {stems[i + 1]}" for i in range(len(stems) - 1)}
    return unigrams, bigrams


def _parse_skill_md(skill_md: Path) -> dict[str, Any]:
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    fm_match = re.match(r"^---\s*\n(.*?)\n---\s*\n([\s\S]*)$", text, re.DOTALL)
    if not fm_match:
        return {"name": skill_md.parent.name, "description": "", "tags": [], "body": text}

    fm_text, body = fm_match.group(1), fm_match.group(2)
    name = ""
    desc = ""
    tags: list[str] = []

    lines = fm_text.splitlines()
    i = 0
    in_tags = False
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if in_tags and stripped.startswith("- "):
            tags.append(stripped[2:].strip().strip('"').strip("'"))
            i += 1
            continue
        if ":" in raw:
            key, val = raw.split(":", 1)
            k = key.strip()
            v = val.strip()
            in_tags = (k == "tags" and not v)
            if k == "name":
                name = v.strip('"').strip("'")
            elif k == "description":
                if v in {">", ">-", "|", "|-"}:
                    blk: list[str] = []
                    i += 1
                    while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                        blk.append(lines[i].strip())
                        i += 1
                    desc = " ".join(p for p in blk if p).strip()
                    continue
                desc = v.strip('"').strip("'")
            elif k == "tags" and v.startswith("[") and v.endswith("]"):
                tags = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",") if x.strip()]
        i += 1

    body_no_code = re.sub(r"```[\s\S]*?```", "", body)
    return {"name": name or skill_md.parent.name, "description": desc, "tags": tags, "body": body_no_code}


def build_profile(skill_md: Path) -> dict[str, Any]:
    parsed = _parse_skill_md(skill_md)
    desc = parsed["description"]
    parts = re.split(r"Do\s+NOT\s+use\s+for\s*:", desc, maxsplit=1, flags=re.IGNORECASE)
    pos_desc = parts[0]
    neg_desc = parts[1] if len(parts) > 1 else ""

    fm_text = f"{parsed['name']} {pos_desc} {' '.join(parsed['tags'])}"
    fm_uni, fm_bi = _tokenize(fm_text)
    neg_uni, neg_bi = _tokenize(neg_desc)
    body_uni, _ = _tokenize(parsed["body"])

    explicit_cmds = {m.lower() for m in re.findall(r"/[a-z][a-z0-9_-]+", pos_desc)}
    explicit_cmds.add(parsed["name"].lower())
    excluded_skills = {m.lower() for m in re.findall(r"\(([a-z0-9][a-z0-9-]+)\)", neg_desc)}
    neg_only_uni = neg_uni - fm_uni

    return {
        "name": parsed["name"],
        "description": desc,
        "fm_uni": fm_uni,
        "fm_bi": fm_bi,
        "body_uni": body_uni - fm_uni - neg_only_uni,
        "neg_uni": neg_only_uni,
        "neg_bi": neg_bi - fm_bi,
        "explicit_cmds": explicit_cmds,
        "excluded_skills": excluded_skills,
    }


def score_prompt(prompt: str, profile: dict[str, Any]) -> dict[str, Any]:
    low = prompt.lower()
    for excl in profile["excluded_skills"]:
        if excl in low:
            return {
                "score": -5.0,
                "frontmatter_hits": 0,
                "body_hits": 0,
                "negative_hits": 2,
                "triggered": False,
            }

    if any(cmd in low for cmd in profile["explicit_cmds"] if cmd):
        return {
            "score": 10.0,
            "frontmatter_hits": 3,
            "body_hits": 0,
            "negative_hits": 0,
            "triggered": True,
        }

    cleaned = _strip_prompt_negations(prompt)
    p_uni, p_bi = _tokenize(cleaned)

    fm_hits = sorted(p_uni & profile["fm_uni"])
    fm_bi_hits = sorted(p_bi & profile["fm_bi"])
    body_hits = sorted(p_uni & profile["body_uni"])
    neg_hits = sorted(p_uni & profile["neg_uni"])
    neg_bi_hits = sorted(p_bi & profile["neg_bi"])

    fm_score = (2.0 * len(fm_hits)) + (1.5 * len(fm_bi_hits))
    body_bonus = min(1.5, 0.4 * len(body_hits)) if fm_hits else 0.0
    neg_penalty = (2.5 * len(neg_hits)) + (2.0 * len(neg_bi_hits))
    total = round(fm_score + body_bonus - neg_penalty, 2)

    triggered = (len(fm_hits) >= 1) and (total >= TRIGGER_THRESHOLD)
    return {
        "score": total,
        "frontmatter_hits": len(fm_hits),
        "body_hits": len(body_hits),
        "negative_hits": len(neg_hits),
        "triggered": triggered,
    }


def _profile_from_fields(name: str, description: str, tags: list[str], body: str = "") -> dict[str, Any]:
    parts = re.split(r"Do\s+NOT\s+use\s+for\s*:", description, maxsplit=1, flags=re.IGNORECASE)
    pos_desc = parts[0]
    neg_desc = parts[1] if len(parts) > 1 else ""

    fm_text = f"{name} {pos_desc} {' '.join(tags)}"
    fm_uni, fm_bi = _tokenize(fm_text)
    neg_uni, neg_bi = _tokenize(neg_desc)
    body_uni, _ = _tokenize(body)

    explicit_cmds = {m.lower() for m in re.findall(r"/[a-z][a-z0-9_-]+", pos_desc)}
    explicit_cmds.add(name.lower())
    excluded_skills = {m.lower() for m in re.findall(r"\(([a-z0-9][a-z0-9-]+)\)", neg_desc)}
    neg_only_uni = neg_uni - fm_uni

    return {
        "name": name,
        "description": description,
        "fm_uni": fm_uni,
        "fm_bi": fm_bi,
        "body_uni": body_uni - fm_uni - neg_only_uni,
        "neg_uni": neg_only_uni,
        "neg_bi": neg_bi - fm_bi,
        "explicit_cmds": explicit_cmds,
        "excluded_skills": excluded_skills,
    }


def _discover_peer_profiles(skill_md: Path) -> list[dict[str, Any]]:
    peers: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        repo_root = skill_md.resolve().parents[3]
        suite_parent = repo_root.parent
    except IndexError:
        suite_parent = None
    if suite_parent and suite_parent.is_dir():
        for candidate in sorted(suite_parent.glob("*/.agents/skills/*/SKILL.md")):
            if candidate.resolve() == skill_md.resolve():
                continue
            prof = build_profile(candidate)
            peers.append(prof)
            seen.add(prof["name"])
    snap = skill_md.resolve().parent / "evals" / "peer_snapshots.json"
    if snap.is_file():
        try:
            sdata = json.loads(snap.read_text(encoding="utf-8"))
            for item in sdata.get("peers", []):
                pname = str(item.get("name", "")).strip()
                pdesc = str(item.get("description", "")).strip()
                ptags = [str(t) for t in item.get("tags", [])]
                if pname and pdesc and pname not in seen:
                    peers.append(_profile_from_fields(pname, pdesc, ptags))
                    seen.add(pname)
        except (OSError, json.JSONDecodeError):
            pass
    return peers


def run_evals(evals_path: Path, skill_md: Path | None = None) -> tuple[bool, dict[str, Any]]:
    if not evals_path.is_file():
        return False, {"status": "FAIL", "error": f"Evals file not found: {evals_path}"}

    target_skill_md = skill_md if skill_md is not None else (evals_path.resolve().parent.parent / "SKILL.md")
    if not target_skill_md.is_file():
        return False, {"status": "FAIL", "error": f"SKILL.md not found: {target_skill_md}"}

    data = json.loads(evals_path.read_text(encoding="utf-8"))
    skill_name = data.get("skill_name", "")
    evals = data.get("evals", [])
    errors: list[str] = []

    if not skill_name or not isinstance(evals, list):
        return False, {"status": "FAIL", "error": "evals.json must define skill_name and evals list"}

    profile = build_profile(target_skill_md)
    peers = _discover_peer_profiles(target_skill_md)
    if not profile["description"]:
        errors.append("SKILL.md has empty frontmatter description")

    pos = [e for e in evals if e.get("type") == "positive"]
    neg = [e for e in evals if e.get("type") == "negative"]

    if len(pos) < MIN_POSITIVE_EVALS:
        errors.append(f"Expected >= {MIN_POSITIVE_EVALS} positive evals, found {len(pos)}")
    if len(neg) < MIN_NEGATIVE_EVALS:
        errors.append(f"Expected >= {MIN_NEGATIVE_EVALS} negative evals, found {len(neg)}")

    pos_passed = 0
    neg_passed = 0
    results: list[dict[str, Any]] = []
    for idx, item in enumerate(evals):
        prompt = str(item.get("prompt", "")).strip()
        ev_type = item.get("type")
        exp_trigger = item.get("expected_trigger")
        exp_skill = item.get("expected_skill")
        expectations = item.get("expectations", [])

        if not prompt:
            errors.append(f"Eval[{idx}] has empty prompt")
        if not isinstance(expectations, list) or not expectations:
            errors.append(f"Eval[{idx}] must include non-empty expectations list")

        self_eval = score_prompt(prompt, profile)
        triggered = self_eval["triggered"]

        best_peer = None
        best_peer_score = TRIGGER_THRESHOLD - 0.01
        for peer in peers:
            ps = score_prompt(prompt, peer)
            if ps["triggered"] and ps["score"] > best_peer_score:
                best_peer_score = ps["score"]
                best_peer = peer["name"]

        if triggered and best_peer is not None and best_peer_score > self_eval["score"]:
            triggered = False

        routed = skill_name if triggered else (best_peer or "none")

        if ev_type == "positive":
            if exp_trigger is not True or exp_skill != skill_name:
                errors.append(f"Eval[{idx}] positive case must set expected_trigger=true and expected_skill={skill_name}")
            if triggered:
                pos_passed += 1
            else:
                errors.append(f"Eval[{idx}] positive prompt failed to trigger '{skill_name}' (score={self_eval['score']}, routed={routed})")
        elif ev_type == "negative":
            if exp_trigger is not False or exp_skill == skill_name:
                errors.append(f"Eval[{idx}] negative case must set expected_trigger=false and expected_skill!={skill_name}")
            if not triggered:
                neg_passed += 1
            else:
                errors.append(f"Eval[{idx}] negative prompt falsely triggered '{skill_name}' (score={self_eval['score']})")
        else:
            errors.append(f"Eval[{idx}] invalid type: {ev_type}")

        results.append(
            {
                "id": item.get("id", idx),
                "type": ev_type,
                "expected_trigger": exp_trigger,
                "triggered": triggered,
                "routed": routed,
                "expected_skill": exp_skill,
                "score": self_eval["score"],
                "frontmatter_hits": self_eval["frontmatter_hits"],
                "negative_hits": self_eval["negative_hits"],
            }
        )

    passed = len(errors) == 0
    return passed, {
        "status": "PASS" if passed else "FAIL",
        "skill_name": skill_name,
        "positive_count": len(pos),
        "negative_count": len(neg),
        "metrics": {
            "positive_recall": round((pos_passed / len(pos)) * 100, 1) if pos else 0.0,
            "negative_specificity": round((neg_passed / len(neg)) * 100, 1) if neg else 0.0,
            "missed_positives": len(pos) - pos_passed,
            "false_triggers": len(neg) - neg_passed,
            "peers_loaded": [p["name"] for p in peers],
            "source_skill_md": str(target_skill_md),
        },
        "results": results,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate evals.json against live SKILL.md description routing.")
    parser.add_argument("evals_json", help="Path to evals/evals.json")
    parser.add_argument("--skill-md", default=None, help="Optional explicit path to SKILL.md")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    ok, result = run_evals(
        Path(args.evals_json),
        skill_md=Path(args.skill_md) if args.skill_md else None,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        m = result.get("metrics", {})
        print(
            f"[{result['status']}] {result.get('skill_name', '')} "
            f"pos={result.get('positive_count', 0)} neg={result.get('negative_count', 0)} "
            f"recall={m.get('positive_recall', 0)}% specificity={m.get('negative_specificity', 0)}%"
        )
        for err in result.get("errors", []):
            print(f"  - {err}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
