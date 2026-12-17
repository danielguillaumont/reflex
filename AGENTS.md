# AGENTS.md

Rules for anyone working in this repository, by hand or with tools.

Reflex is an open-source responder for leaked and stolen cloud credentials.
`BUILD_PLAN.md` is the source of truth. Read the section for the current milestone before
changing code.

## Rules that never bend

- **Read-only, except reversible containment (ADR-0004).** No code path may change anything in
  AWS, Entra, Azure or GitHub, except the Tier 1 containment actions and their undo calls in
  `src/reflex_responder/react/`. Those run only through the containment allowlist, and only
  with `mode: react`, a matching `scope` and `--execute`. Every cloud call goes through the
  allowlists in `safety.py`. Adding an operation means adding it to an allowlist and to
  `docs/permissions.md`, with a test. Tests and CI never touch a real account.
- **Secrets never persist.** A leaked secret enters only by stdin or a file, lives in memory
  only, and never appears in a file, log line, exception message, test snapshot or commit.
  Store only derived values: kind, SHA-256 fingerprint, first 4 and last 4 characters.
- **Never guess an API.** Any endpoint, field, event name or permission not checked against
  current vendor docs gets `# TODO(verify): <what to check>`.
- **Grade claims.** Confirmed means evaluated or seen in logs. Possible means granted but not
  fully evaluated. Unknown means the source was missing. A missing log source is a gap, never
  "no activity."
- **No real offensive tooling.** Lab emulators are short scripts written here, run only in
  lab accounts.
- Test fixtures use fake credentials that can't work, labelled as fake, with documentation IP
  ranges (203.0.113.0/24, 198.51.100.0/24) and account ID 111111111111.

## Commands

```bash
uv sync                      # install
uv run pytest                # tests (live tests need REFLEX_LIVE=1)
uv run ruff check --fix      # lint
uv run ruff format           # format
uv run mypy src tests scripts lab  # strict types
uv run reflex --help
```

## Workflow

- One milestone per pull request, in the order of BUILD_PLAN.md section 12 (v0.1),
  section 17.5 (v0.2), section 18.7 (v0.3), section 19.6 (v0.4), section 20.6 (v0.5),
  section 21.6 (v1.0), section 22.6 (v2.0), section 23.5 (v3.0), section 24.5 (v4.0),
  section 25.5 (v5.0), section 26.5 (v6.0), section 27.5 (v7.0), section 28.5 (v8.0) and
  section 29.5 (v9.0).
- Each milestone ends with its "Done when" check passing in CI.
- Update CHANGELOG.md under "Unreleased" in the same PR.
