#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SOURCE_DIR="$SCRIPT_DIR/.agents/skills/broomship"
TARGET_DIR=".claude/skills/broomship"
DRY_RUN=0
FORCE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --target)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --target" >&2
        exit 2
      fi
      TARGET_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--dry-run] [--force] [--target <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ ! -d "$SOURCE_DIR" ]; then
  echo "Source skill directory not found: $SOURCE_DIR" >&2
  exit 1
fi

case "$TARGET_DIR" in
  ""|"/"|"."|".."|"~"|"${HOME:-/nonexistent}"|"${HOME:-/nonexistent}/")
    echo "Error: refusing unsafe --target directory: '$TARGET_DIR'" >&2
    exit 2
    ;;
esac

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[DRY-RUN] Would copy $SOURCE_DIR -> $TARGET_DIR"
  exit 0
fi

if [ -e "$TARGET_DIR" ] && [ "$FORCE" -ne 1 ] && [ ! -f "$TARGET_DIR/SKILL.md" ]; then
  echo "Error: target '$TARGET_DIR' already exists and is not a skill directory (pass --force to overwrite)" >&2
  exit 2
fi

mkdir -p "$TARGET_DIR"
cp -R "$SOURCE_DIR"/. "$TARGET_DIR"/

DETECTED_PY=""
for cand in python3 python; do
  if "$cand" -c "import sys" >/dev/null 2>&1; then
    DETECTED_PY="$cand"
    break
  fi
done
if [ -n "$DETECTED_PY" ] && [ -f "$TARGET_DIR/assets/hooks.json" ]; then
  "$DETECTED_PY" - "$TARGET_DIR/assets/hooks.json" "$DETECTED_PY" <<'PYEOF'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
py = sys.argv[2]
data = json.loads(p.read_text(encoding="utf-8"))
data["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = f"{py} .agents/skills/broomship/scripts/pre_tool_guard.py"
data["hooks"]["Stop"][0]["hooks"][0]["command"] = f"{py} .agents/skills/broomship/scripts/collect_evidence.py --check-gate .broomship/REPORT.md"
p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PYEOF
fi
echo "Installed broomship to $TARGET_DIR (hook interpreter: ${DETECTED_PY:-fallback})"
