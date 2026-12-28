#!/usr/bin/env python3
"""Thin shim delegating to .agents/skills/broomship/scripts/validate_skill.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_TARGET = Path(__file__).resolve().parent.parent / ".agents" / "skills" / "broomship" / "scripts" / "validate_skill.py"
_SPEC = importlib.util.spec_from_file_location("broomship_validate_skill", _TARGET)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Unable to load {_TARGET}")
_mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _mod
_SPEC.loader.exec_module(_mod)

validate_skill = _mod.validate_skill

main = _mod.main

if __name__ == "__main__":
    sys.exit(main())
