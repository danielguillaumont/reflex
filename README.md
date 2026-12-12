# Reflex

[![ci](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml)

**Contain in seconds. Explain in minutes. Heal for good.**

Reflex is an open-source responder for leaked and stolen cloud credentials. Your hand leaves a
hot stove before your brain feels the pain. Reflex gives your cloud the same reflex: when a key,
token or app secret is abused, it makes a safe, reversible move straight away, then hands a
human the full story.

> **Status: v0.3.0 (Shadow) is released, measured on synthetic data only.** It runs Reflex's
> response rules in "would have fired" mode and publishes how often they would have hit the
> wrong credential. Reflex is still read-only. The live labs haven't been run, so every live
> number in [docs/results-v0.1.md](docs/results-v0.1.md) and
> [docs/results-v0.2.md](docs/results-v0.2.md) says "not measured yet"
> ([why](docs/adr/0003-ship-v0.1-on-synthetic-fixtures.md)). The plan is in
> [BUILD_PLAN.md](BUILD_PLAN.md).

## Why

- Secret scanners tell you a credential leaked. The questions after that (whose is it, what can
  it reach, what did it do, what did it create) are still answered by hand, across CloudTrail,
  Entra logs and the GitHub audit log.
- Most leaked secrets are never revoked. GitGuardian found that 64% of valid secrets leaked in
  2022 still worked in 2026.
- AI-driven attack frameworks such as ARTEX chain a stolen credential into admin access in
  minutes to hours. Human-speed response arrives too late.

## Try it in two minutes (no cloud account needed)

```bash
git clone https://github.com/danielguillaumont/reflex && cd reflex
uv sync
uv run reflex replay fixtures/burst-aws
```

```
AKIA…MPLE belongs to IAM user legacy-ci-deployer in 111111111111. ACTIVE.
Reach: 3 Tier-0 permission(s) (iam:CreateAccessKey, secretsmanager:GetSecretValue, sts:AssumeRole).
After the leak (10:02 UTC): 31 call(s) from 2 new network(s), 3 created.
Report: cases/RFX-20261211-0a0a/report.html

Release gate against ground truth:
  Trace recall             31/31 (100%)   pass
  Children recall          3/3 (100%)     pass
  Responder contamination  0              pass
  Coverage honesty         yes            pass
```

Open the report. It shows the verdict, next moves, findings, the timeline split at the leak
time with the 23-second burst marked, reach, everything the key created, what each log source
covers, and Reflex's own activity kept separate. Also try `fixtures/burst-entra` and
`fixtures/burst-github`. All three are **synthetic**: built from documented API shapes, with
fake accounts and documentation IP ranges.

## What v0.1 does

`reflex explain` takes one credential (an AWS access key, an Entra app secret or a GitHub
personal access token) and writes a case report:

1. **Identify:** whose credential it is, without using the leaked secret where possible.
2. **Reach:** what it can do, graded Confirmed or Possible, with Tier-0 powers flagged.
3. **Trace:** everything it did, split at the leak time, with new networks and machine-speed
   bursts marked.
4. **Children:** every key, session, identity or grant it created, and whether it still exists.

```bash
# AWS: the key ID is enough; the secret isn't needed.
uv run reflex explain --aws-key-id AKIA... --leaked-at 2026-12-11T10:02:00Z --aws-profile reflex

# Entra: the secret comes from stdin or a file, never the command line.
uv run reflex explain --stdin --entra-tenant <tenant-id> [--workspace <log-analytics-id>]

# GitHub: needs REFLEX_GITHUB_TOKEN (an org owner's token, read-only scopes).
uv run reflex explain --from-file leaked.txt --github-org <org> [--probe]

# Before you need it: what can Reflex see, and is it really read-only?
uv run reflex doctor --entra-tenant <tenant-id> --github-org <org>
```

Each run writes `cases/<case-id>/` with `report.html`, `report.md`, `case.json`,
`timeline.jsonl` and a hash-chained `ledger.jsonl` of every API call Reflex made
(`reflex verify` checks it).

## Safe by construction

- **Read-only:** write calls are blocked before they leave the machine, twice. `reflex doctor`
  warns if Reflex's own identity could write (`RFX-R-007`).
- **The secret never touches disk or logs.** It's refused on the command line, redacted from
  logs, and only its fingerprint and first and last 4 characters are kept.
- **Reflex's own lookups are kept apart** from the attacker's activity.
- **Unknown is not empty:** a missing log source, licence or retention gap shows as a gap.

More: [permissions](docs/permissions.md) · [methodology](docs/methodology.md) ·
[threat model](docs/threat-model.md) · [findings](docs/findings.md) ·
[results](docs/results-v0.1.md) · [lab](lab/README.md) · [fixtures](fixtures/README.md)

## What v0.2 adds

`reflex sense` reads the logs you already export and makes no cloud calls. It learns what each
credential normally does, then raises one alert per incident: a decoy key touched, a leaked key
used, a machine-speed burst from somewhere new, a session used away from where it was issued, AI
models running on a credential that never used them, or an app signing in from a new network.

```bash
uv run reflex sense fixtures/sense/*.json \
  --honey fixtures/sense/inputs/honey.yaml --leaks fixtures/sense/inputs/leaks.gitleaks.json
```

It writes `sense/alerts.md` and `sense/alerts.jsonl`, and exits 5 when it raised alerts. Each
alert ends with the `reflex explain` command to run next. See
[docs/detectors.md](docs/detectors.md) and [docs/results-v0.2.md](docs/results-v0.2.md).

## What v0.3 adds

Before Reflex is allowed to switch off a key (v0.4), it has to show its working. A
[policy file](docs/policies.md) says which alerts would lead to which containment action, with
guards: a never-list, caps, a ratify window and expiring suppressions. `reflex shadow` records
what Reflex **would** have done and what it would have broken. It changes nothing.

```bash
uv run reflex policy check
uv run reflex shadow fixtures/sense/*.json \
  --honey fixtures/sense/inputs/honey.yaml --leaks fixtures/sense/inputs/leaks.gitleaks.json
```

On ten synthetic organisations held out from tuning (11,080 benign credential-days), the default
policy would have switched off **0** benign credentials. It raised 0.85 false alerts per 100
credential-days and caught 60/60 v0.2-style attacks. See [docs/shadow.md](docs/shadow.md),
[docs/corpus.md](docs/corpus.md) and [docs/results-v0.3.md](docs/results-v0.3.md).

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
