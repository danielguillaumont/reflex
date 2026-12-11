# Reflex

[![ci](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml)

**Contain in seconds. Explain in minutes. Heal for good.**

Reflex is an open-source responder for leaked and stolen cloud credentials. Your hand leaves a
hot stove before your brain feels the pain. Reflex gives your cloud the same reflex: when a key,
token or app secret is abused, it makes a safe, reversible move straight away, then hands a
human the full story.

> **Status: M0, project skeleton.** Nothing below works yet. The commands exist and say which
> milestone builds them. The plan is in [BUILD_PLAN.md](BUILD_PLAN.md).

## Why

- Secret scanners tell you a credential leaked. The questions after that (whose is it, what can
  it reach, what did it do, what did it create) are still answered by hand, across CloudTrail,
  Entra logs and the GitHub audit log.
- Most leaked secrets are never revoked. GitGuardian found that 64% of valid secrets leaked in
  2022 still worked in 2026.
- AI-driven attack frameworks such as ARTEX chain a stolen credential into admin access in
  minutes to hours. Human-speed response arrives too late.

## What v0.1 will do

`reflex explain` takes one credential (an AWS access key, an Entra app secret or a GitHub
personal access token) and writes a case report:

1. **Identify:** whose credential it is, without using the leaked secret where possible.
2. **Reach:** what it can do, graded Confirmed or Possible, with Tier-0 powers flagged.
3. **Trace:** everything it did, split at the leak time, with new networks and machine-speed
   bursts marked.
4. **Children:** every key, role, identity or grant it created.

It is **read-only by construction**: write calls are blocked before they leave the machine, the
secret never touches disk or logs, and Reflex's own lookups are kept apart from the attacker's
activity.

## Roadmap

| Version | Theme | What it adds |
|---|---|---|
| v0.1 | Explain | Identify, Reach, Trace, Children for AWS, Entra and GitHub |
| v0.2 | Sense | Detect abuse: leaks, honey keys, machine-speed bursts, stolen sessions, LLM spend |
| v0.3 | Shadow | Reflex policies in "would have fired" mode, with a measured false-positive rate |
| v0.4 | React | Automatic, reversible containment with undo and human ratification |
| v0.5 | Heal | Rotation, proof the old credential is dead, move to short-lived credentials |
| v1.0 | The Race | Public benchmark: emulated agentic attacker against Reflex |

## Development

Needs [uv](https://docs.astral.sh/uv/) and Python 3.12.

```bash
uv sync
uv run reflex --version
uv run pytest
uv run pre-commit install
```

The package is published as `reflex-responder` and imported as `reflex_responder`, so it can't
clash with the unrelated Reflex web framework. See [ADR-0002](docs/adr/0002-package-naming.md).

## License

[MIT](LICENSE)
