# Four-Pass Production Hardening (`Before -> After`)

`/broomship scrub` runs `scripts/repo_readiness_scan.py` to score a repository from `0` to `100` across four equal 25-point passes (`--threshold 80` by default). Remediate issues pass-by-pass and re-run with `--baseline <before-score>` to verify a clean `Before -> After` delta.

## Pass 1 — Security (25 pts)

- Replace hardcoded API keys, tokens, and inline credentials with environment variable lookups.
- Provide an example template file whenever environment variables are consumed by the application.
- Eliminate dynamic code evaluation, raw HTML injection sinks, and `shell=True` subprocess invocations.

## Pass 2 — Backend & Database Integrity (25 pts)

- Convert interpolated SQL strings into parameterized queries or typed ORM bindings.
- Replace bare exception catches with structured error handling and contextual logging.
- Hoist database queries out of loops (batch fetches / joins) to eliminate N+1 query cascades.
- Enforce authentication/session guards and rate limiting on mutating API routes (`POST`, `PUT`, `PATCH`, `DELETE`).
- Scope direct record-ID lookups from request parameters with explicit user/owner/tenant predicates to prevent IDOR.

## Pass 3 — UI Anti-Slop (25 pts)

- Replace hardcoded hex colors in UI components and stylesheets with semantic design tokens.
- Remove placeholder copy and template filler text.
- Ensure async views provide loading skeletons, empty states, and React/UI error boundaries.

## Pass 4 — Launch Hygiene (25 pts)

- Pin floating wildcard or `latest` package specifiers to explicit semver ranges or lockfile versions.
- Ensure automated tests exist under `tests/` and execute cleanly before merge.

## Iteration Loop

1. Run `python .agents/skills/broomship/scripts/repo_readiness_scan.py . --json` to capture `before`.
2. Fix Pass 1 -> Pass 4 findings in priority order.
3. Re-run with `--baseline <before>` until `score >= 80` (`PASS`).
