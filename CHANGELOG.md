# Changelog

All notable changes to this project are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- M0: project skeleton. uv project, strict mypy, ruff, pytest, pre-commit with gitleaks,
  CI on Linux and Windows with a checksum-verified gitleaks history scan, Dependabot for
  actions and Python.
- `reflex` CLI with `--version` and the v0.1 command shape (`explain`, `replay`, `doctor`,
  `verify`). Unbuilt commands exit with code 2 and name their milestone.
- BUILD_PLAN.md, CLAUDE.md, SECURITY.md, ADR-0001 (read-only by construction),
  ADR-0002 (package naming).
