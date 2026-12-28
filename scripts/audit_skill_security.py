#!/usr/bin/env python3
"""Thin shim delegating to .agents/skills/broomship/scripts/audit_skill_security.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_TARGET = Path(__file__).resolve().parent.parent / ".agents" / "skills" / "broomship" / "scripts" / "audit_skill_security.py"
_SPEC = importlib.util.spec_from_file_location("broomship_audit_skill_security", _TARGET)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Unable to load {_TARGET}")
_mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _mod
_SPEC.loader.exec_module(_mod)

main = _mod.main

if __name__ == "__main__":
    sys.exit(main())
