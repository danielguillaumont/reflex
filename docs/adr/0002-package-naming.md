# ADR-0002: Package naming

- **Status:** Accepted
- **Date:** 2026-12-11

## Context

"Reflex" is also the name of a popular, unrelated Python web framework. It owns the `reflex`
name on PyPI and uses `import reflex` and a `reflex` command. Installing both into one
environment under the same import name would break one of them.

## Decision

| What | Name |
|---|---|
| Product and repository | Reflex, `reflex` |
| Python distribution | `reflex-responder` |
| Import package | `reflex_responder` |
| Command | `reflex` |

## Consequences

- No import clash with the web framework, ever.
- The `reflex` command could still clash on `PATH` if someone installs both tools globally.
  The README recommends `uv tool install` or `pipx`, which isolate environments but share a
  bin directory. If this becomes a real problem, add a second entry point such as `rfx`
  rather than renaming the product.
- If the product is renamed before v0.1.0, only this table, `pyproject.toml` and the import
  package change.
