# Broomship Pre-PR Verification Report

- **Repository:** `<repo-name>`
- **Generated At:** `<iso-8601-timestamp>`
- **Overall Status:** `<PASS | WARN>`

## Harness Health

- **Command:** `/broomship doctor` (`scripts/skill_doctor.py`)
- **Grade:** `<A-F>` (`<score>/100`)
- **Context Cliff:** `<within 1% Claude / 2% Codex budget>`
- **Trigger Collisions:** `<0>`

## Security Firewall

- **Command:** `/broomship bolt` (`scripts/audit_skill_security.py` + `scripts/pre_tool_guard.py`)
- **Audit Status:** `<PASS>` (`risk_score: 0/100`)
- **Hooks Armed:** `PreToolUse` (`timeout: 3`, `onFailure: block`) + `Stop` gate

## Hardening Scorecard

- **Command:** `/broomship scrub` (`scripts/repo_readiness_scan.py`)
- **Readiness Trajectory:** `<before> -> <after>/100`
- **Pass Breakdown:** Security `<25/25>` | Backend/DB `<25/25>` | UI Anti-Slop `<25/25>` | Launch Hygiene `<25/25>`

## Runtime Proof

- **Command:** `/broomship receipt` (`scripts/collect_evidence.py`)
- **Test Suite:** `<PASS / SKIPPED>`
- **Visual / WebGL Reports:** `<attached or not applicable>`
- **Diff Summary:** `<git diff --stat summary>`
