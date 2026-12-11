# Changelog

All notable changes to this project are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- M1: secret intake. `reflex explain` reads one credential from `--stdin`, `--from-file` or
  `--aws-key-id`, classifies it (AWS access and session keys, GitHub classic, fine-grained,
  OAuth and app tokens, Entra client secrets) and prints its kind, display form and
  fingerprint. The value is held in a `Secret` that never prints or pickles; only derived
  values are kept (SHA-256 fingerprint, first and last 4 characters, GitHub `hashed_token`,
  Entra `hint`). AWS input keeps only the key ID.
- Secrets passed as command-line arguments are refused (exit 3) with a warning that they are
  now in shell history. A logging filter redacts known secrets from log records and exceptions.
- Exit codes: 0 ok, 1 error, 2 usage, 3 refused, 4 not built yet.
- M0: project skeleton. uv project, strict mypy, ruff, pytest, pre-commit with gitleaks,
  CI on Linux and Windows with a checksum-verified gitleaks history scan, Dependabot for
  actions and Python.
- `reflex` CLI with `--version` and the v0.1 command shape (`explain`, `replay`, `doctor`,
  `verify`). Unbuilt commands exit with code 2 and name their milestone.
- BUILD_PLAN.md, CLAUDE.md, SECURITY.md, ADR-0001 (read-only by construction),
  ADR-0002 (package naming).
