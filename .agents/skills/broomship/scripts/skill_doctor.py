#!/usr/bin/env python3
"""Skill Doctor: context-cliff budget, bloat, link integrity, and trigger-collision linter."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

CLAUDE_1PCT_CHARS = 2000
CODEX_2PCT_CHARS = 4000
BANNED_COLLISION_NAMES = {"slopbroom", "shipscrub", "vibescrub", "broomops"}

STOPWORDS = {
    "a", "an", "and", "or", "the", "for", "to", "of", "in", "on", "with", "use",
    "this", "that", "from", "by", "as", "is", "are", "be", "when", "do", "not",
    "using", "all", "any", "into", "over", "via", "style", "build", "create",
}

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
BACKTICK_PATH_RE = re.compile(r"`((?:references|scripts|assets|commands)/[^`\s]+)`")


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return s


def parse_frontmatter(text: str) -> tuple[dict[str, Any], int]:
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

def discover_skills(inputs: list[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        rp = p.resolve()
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            found.append(rp)

    for raw in inputs:
        if not raw.exists():
            continue
        if raw.is_file() and raw.name == "SKILL.md":
            add(raw)
            continue
        if (raw / "SKILL.md").is_file():
            add(raw / "SKILL.md")
            continue
        for pattern in (
            "*/SKILL.md",
            ".agents/skills/*/SKILL.md",
            ".claude/skills/*/SKILL.md",
            ".cursor/skills/*/SKILL.md",
            "skills/*/SKILL.md",
        ):
            for match in sorted(raw.glob(pattern)):
                add(match)
    return found


def _positive_tokens(desc: str) -> tuple[set[str], set[str], str]:
    parts = re.split(r"Do\s+NOT\s+use\s+for\s*:", desc, maxsplit=1, flags=re.IGNORECASE)
    pos_text = parts[0]
    neg_text = parts[1] if len(parts) > 1 else ""
    words = [
        w for w in re.findall(r"[a-z0-9][a-z0-9_-]+", pos_text.lower())
        if w not in STOPWORDS and len(w) > 2
    ]
    unigrams = set(words)
    bigrams = {f"{words[i]} {words[i + 1]}" for i in range(len(words) - 1)}
    return unigrams, bigrams, neg_text.lower()


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def inspect_suite(paths: list[Path]) -> dict[str, Any]:
    skill_files = discover_skills(paths)
    if not skill_files:
        return {
            "grade": "F",
            "score": 0,
            "skills_count": 0,
            "total_description_chars": 0,
            "estimated_tokens": 0,
            "claude_1pct_cliff": False,
            "codex_2pct_cliff": False,
            "collisions": [],
            "skills": [],
            "errors": ["No SKILL.md files discovered in provided paths"],
            "warnings": [],
        }

    skills_info: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []
    total_desc_chars = 0

    for skill_md in skill_files:
        skill_dir = skill_md.parent
        text = skill_md.read_text(encoding="utf-8", errors="replace")
        line_count = len(text.splitlines())
        meta, _ = parse_frontmatter(text)
        name = str(meta.get("name") or skill_dir.name)
        desc = str(meta.get("description") or "")
        desc_len = len(desc)
        total_desc_chars += desc_len

        skill_errs: list[str] = []
        skill_warns: list[str] = []

        if name.lower() in BANNED_COLLISION_NAMES or skill_dir.name.lower() in BANNED_COLLISION_NAMES:
            skill_errs.append(f"{name}: banned colliding skill folder/name ({skill_dir.name})")

        for req in ("name", "description", "version", "author", "tags"):
            if req not in meta or not meta[req]:
                skill_errs.append(f"{name}: missing required frontmatter key '{req}'")

        if desc_len < 120 or desc_len > 250:
            skill_warns.append(f"{name}: description length {desc_len} outside 120-250 char target")
        if "do not use for:" not in desc.lower():
            skill_errs.append(f"{name}: description missing 'Do NOT use for:' boundary")

        if line_count > 350:
            skill_errs.append(f"{name}: SKILL.md has {line_count} lines (> 350 critical bloat)")
        elif line_count > 280:
            skill_warns.append(f"{name}: SKILL.md has {line_count} lines (> 280 warning)")

        for target in LINK_RE.findall(text) + BACKTICK_PATH_RE.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_clean = target.split("#", 1)[0]
            resolved = (skill_dir / target_clean).resolve()
            try:
                resolved.relative_to(skill_dir.resolve())
            except ValueError:
                skill_errs.append(f"{name}: relative link escapes skill directory: {target}")
                continue
            if not resolved.exists():
                skill_errs.append(f"{name}: broken relative link: {target}")

        evals_path = skill_dir / "evals" / "evals.json"
        if not evals_path.is_file():
            skill_warns.append(f"{name}: missing evals/evals.json")

        errors.extend(skill_errs)
        warnings.extend(skill_warns)

        uni, bi, neg = _positive_tokens(desc)
        skills_info.append(
            {
                "name": name,
                "path": str(skill_md),
                "lines": line_count,
                "description_chars": desc_len,
                "estimated_tokens": math.ceil(desc_len / 4),
                "errors": skill_errs,
                "warnings": skill_warns,
                "_uni": uni,
                "_bi": bi,
                "_neg": neg,
            }
        )

    collisions: list[dict[str, Any]] = []
    for i in range(len(skills_info)):
        for j in range(i + 1, len(skills_info)):
            a = skills_info[i]
            b = skills_info[j]
            uni_sim = _jaccard(a["_uni"], b["_uni"])
            bi_sim = _jaccard(a["_bi"], b["_bi"])
            combined = 0.65 * uni_sim + 0.35 * bi_sim

            a_excludes_b = b["name"].lower() in a["_neg"]
            b_excludes_a = a["name"].lower() in b["_neg"]
            mutual_exclusion = a_excludes_b and b_excludes_a

            if a["name"].lower() == b["name"].lower():
                collisions.append(
                    {
                        "skill_a": a["name"],
                        "skill_b": b["name"],
                        "similarity": 1.0,
                        "reason": "Duplicate skill name",
                    }
                )
            elif combined >= 0.60 or (combined >= 0.35 and not mutual_exclusion):
                collisions.append(
                    {
                        "skill_a": a["name"],
                        "skill_b": b["name"],
                        "similarity": round(combined, 3),
                        "reason": "High trigger phrase overlap without mutual Do NOT use for exclusion",
                    }
                )

    for info in skills_info:
        info.pop("_uni", None)
        info.pop("_bi", None)
        info.pop("_neg", None)

    claude_cliff = total_desc_chars > CLAUDE_1PCT_CHARS
    codex_cliff = total_desc_chars > CODEX_2PCT_CHARS
    if claude_cliff:
        warnings.append(
            f"Suite description chars ({total_desc_chars}) exceed Claude 1% cliff ({CLAUDE_1PCT_CHARS})"
        )
    if codex_cliff:
        errors.append(
            f"Suite description chars ({total_desc_chars}) exceed Codex 2% cliff ({CODEX_2PCT_CHARS})"
        )

    score = 100 - (20 * len(errors)) - (25 * len(collisions)) - (5 * len(warnings))
    if claude_cliff:
        score -= 10
    score = max(0, score)

    if score >= 90 and len(errors) == 0 and len(collisions) == 0:
        grade = "A"
    elif score >= 80 and len(errors) == 0 and len(collisions) == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return {
        "grade": grade,
        "score": score,
        "skills_count": len(skills_info),
        "total_description_chars": total_desc_chars,
        "estimated_tokens": math.ceil(total_desc_chars / 4),
        "claude_1pct_cliff": claude_cliff,
        "codex_2pct_cliff": codex_cliff,
        "collisions": collisions,
        "skills": skills_info,
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Skill harness doctor & collision linter.")
    parser.add_argument("paths", nargs="+", help="Repo directories or SKILL.md paths to inspect")
    parser.add_argument("--json", action="store_true", help="Emit JSON health card")
    args = parser.parse_args(argv)

    result = inspect_suite([Path(p) for p in args.paths])
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"Skill Health Card: Grade {result['grade']} ({result['score']}/100) | "
            f"skills={result['skills_count']} chars={result['total_description_chars']} "
            f"collisions={len(result['collisions'])}"
        )
        for err in result["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
        for col in result["collisions"]:
            print(f"  COLLISION: {col['skill_a']} <-> {col['skill_b']} ({col['similarity']}): {col['reason']}", file=sys.stderr)
        for warn in result["warnings"]:
            print(f"  WARN: {warn}")

    if result["skills_count"] == 0:
        return 2
    if result["grade"] in {"A", "B"} and not result["errors"] and not result["collisions"]:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
