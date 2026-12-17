# Reflex

<p align="center"><img src="docs/brand/banner.svg" alt="Reflex: the hand off the hot stove" width="100%"></p>

[![ci](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml)

**Contain in seconds. Explain in minutes. Heal for good.**

**[See it in the showroom](https://danielguillaumont.github.io/reflex/)**: the published races, and Arc on each one. Simulated.

Reflex is an open-source responder for leaked and stolen cloud credentials. Your hand leaves a
hot stove before your brain feels the pain. Reflex gives your cloud the same reflex: when a key,
token or app secret is abused, it makes a safe, reversible move straight away, then hands a
human the full story.

> **Status: v4.0.0 (The Arc) is released. It has never been run against a real account.**
> v0.4 can switch off a leaked credential on its own and undo it; v0.5 walks the owner through
> replacing it and proves the old one is dead; v1.0 races Reflex against an emulated attacker in
> a simulation; v2.0 acts on a provider's leak report, contains what the attacker made and
> catches slow attackers; v3.0 holds up against an attacker who has read Reflex's source; v4.0
> draws it all in Arc, a local, read-only console. All of it has been tested only against
> stubbed and fake APIs
> ([v0.4 results](docs/results-v0.4.md), [v0.5 results](docs/results-v0.5.md),
> [v1.0 results](docs/results-v1.0.md), [v2.0 results](docs/results-v2.0.md),
> [v3.0 results](docs/results-v3.0.md)). Releases from v3.0.0 are signed by the build that made
> them ([verify](docs/verify-release.md)).
> Without `mode: react` and `--execute`, Reflex stays read-only. The live labs haven't been run, so every live number in
> the results docs says "not measured yet"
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

- **Read-only, except reversible containment:** write calls are blocked before they leave the
  machine, twice. `reflex doctor` warns if Reflex's read-only identity could write
  (`RFX-R-007`). The only exception is v0.4's Tier 1 containment
  ([ADR-0004](docs/adr/0004-reversible-containment-by-construction.md)). It needs `mode: react`,
  a scope, `--execute` and a separate `ReflexContain` identity, and every action can be undone.
- **An old secret is used only to prove it's dead.** `reflex heal verify --probe` asks the
  provider once whether it still works, and records that it asked. If a working Entra secret
  returns a token, Reflex drops it unread. Heal never creates or deletes a credential.
- **Shrink only prints** (v2.0). `reflex shrink` writes policies for a human to review and
  apply; it makes no cloud call. v2.0 added no operation to the allowlists (tested).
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

## What v0.4 adds

Reflex can now carry out the reversible actions it only recorded in v0.3. Each one passes its
guards again when it's carried out:
- a kill switch;
- `--execute`;
- the policy's `scope` (where Reflex may act);
- a never-list that must cover Reflex's own roles;
- caps.

Each action waits out a ratify window, so a human can veto it. Every action can be undone.
Actions that can't be undone (removing an Entra secret, revoking a GitHub token) always go to a
human, with the exact command printed.

```bash
uv run reflex policy check src/reflex_responder/react/example.yaml
uv run reflex react logs/*.json --policy reflex.yaml --entra-tenant <tenant-id>  # queue
uv run reflex veto RFX-X-1a2b3c4d5e --reason "the nightly job"                  # or approve
uv run reflex react --apply-due --execute --policy reflex.yaml                   # on a schedule
uv run reflex undo RFX-X-1a2b3c4d5e --execute
```

In the v0.4 gate, against a fake account and tenant, every AWS attack fixture and a decoy Entra
app are contained, then undone back to the exact state before. **Nothing has run against a
real account yet.** See [docs/react.md](docs/react.md) and
[docs/results-v0.4.md](docs/results-v0.4.md).

## What v0.5 adds

Containment switches a credential off; it doesn't fix anything. Heal covers the rest, and it is
read-only: every create, deploy and delete is a printed command a human runs, and Reflex checks
each step from evidence it can read.

```bash
uv run reflex heal plan logs/*.json --aws-key-id AKIA... --until 2026-12-11T00:00:00Z
uv run reflex heal status logs-since/*.json --state .reflex
uv run reflex heal verify --stdin --probe < old-credential.txt   # DEAD, POSSIBLE or ALIVE
uv run reflex debt --max-age 90d                                 # what's still open
```

- **A rotation playbook** built from who actually used the credential, with one step per
  consumer and the check that shows it switched.
- **Proof the old credential is dead:** retested and refused by the provider, gone from its
  inventory, and unused in the logs. A credential that still works is ALIVE (exit 7), never
  rounded down.
- **A way off long-lived secrets** for each consumer: GitHub OIDC to AWS, Entra federated
  credentials, IAM Roles Anywhere, or "rotate on a schedule" stated as a recommendation.
- **Revocation debt:** one page of everything left open, oldest first.

On held-out synthetic data, consumer-finding found 579 / 579 labelled consumers with no
extras. **Nothing has run against a real account yet.** See [docs/heal.md](docs/heal.md) and
[docs/results-v0.5.md](docs/results-v0.5.md).

## What v1.0 adds

**The Race:** an emulated agentic attacker against Reflex, from the moment a credential leaks.
It is a simulation. The attacker acts against an in-memory world, its log records reach
Reflex after a delay, and Reflex runs its real pipeline on them.

```bash
uv run reflex race run --attacker aws-smash --contender react-15m --seed 111 --out showcase
uv run reflex race bench --fixtures fixtures/sense/benign --out race-bench
```

Each race writes `race.html`, a replay on one clock. The benchmark publishes every race, losses
included. The headline is a loss: at agentic speed the attacker reaches its objective in under
a minute, before its logs arrive, in every race. What Reflex changes is how long the attacker
keeps working access, and how much it gets. See [docs/race.md](docs/race.md) and
[docs/results-v1.0.md](docs/results-v1.0.md).

## What v2.0 adds

**Ahead of the Leak:** v1.0 showed that logs arrive too late to stop an agentic attacker's first
read. v2.0 goes after the time before it, and the damage after it.

```bash
uv run reflex sense logs/*.json --leaks secret-scanning-alerts.json --leaks health-events.json
uv run reflex shrink logs/*.json --out shrink/
uv run reflex race run --attacker aws-smash --contender react-v2 --route public --seed 111 --out showcase
```

- **Leak watch:** a key a provider reports exposed (a GitHub secret scanning alert, an AWS
  Health event, AWS's quarantine policy in CloudTrail) is flagged before anyone uses it, and the
  example policy switches it off at once.
- **Lineage:** containing a credential also contains the keys, sessions and Entra secrets it
  made. GitHub deploy keys and webhooks are asks.
- **Slow burn:** a recon sweep is caught at any pace, not only at machine speed.
- **Shrink:** the least-privilege policy for each AWS identity, from what it used. Read-only.
- **Interop:** OCSF Detection Findings and Sigma rules.

In the race, nothing the attacker held still worked at the end in 60 of 80 private-route races
(v1.0's policy: 20 of 80), and a reported AWS key was contained in a median of 3 minutes. It
still never beat an attacker who arrived within 45 seconds of a push. See
[docs/results-v2.0.md](docs/results-v2.0.md).

## What v3.0 adds

**Contested:** Reflex is public, so an attacker can read it. v3.0 races six who have: they copy
Reflex's user agent, frame production users, flood it with decoys, stop the trail, use the key
quietly for days first, or leave a way back in and wait.

```bash
uv run reflex sense logs/*.json --trail-bucket my-trail-bucket
uv run reflex logs verify cloudtrail-export/
uv run reflex mcp out/
uv run reflex race bench --release 3.0 --fixtures fixtures/sense/benign --out race-bench-v3
```

- **Self-defence:** a call is Reflex's own only with its user agent *and* its identity
  (`RFX-S-009` flags the rest); a quarantine policy attached by anyone but AWS waits; caps keep
  room for critical alerts.
- **Blind spots:** an alert when someone turns off the trail, GuardDuty, Config, model
  invocation logging or GitHub secret scanning (`RFX-S-010`); a source going quiet is a gap;
  `reflex logs verify` checks CloudTrail digest files.
- **Footholds:** access that outlives the stolen key is flagged (`RFX-S-011`) and asked about
  until `reflex done`.
- **AI-era credentials:** OpenAI, Google and Hugging Face keys at intake, one key used from many
  new networks at once (`RFX-S-012`), and a read-only MCP server for AI assistants.
- **Baseline maturity:** a network first seen lately with a tool the key never used isn't
  trusted yet.

Against v2.0.0's behaviour, the hiders went from 0 of 40 races alerted to 40 of 40, the framer
from 40 wrong actions to 0, and the flooder's real key from never contained to contained in 20
of 20, at the cost of decoy keys left for a human. Benign cost is unchanged. See
[docs/results-v3.0.md](docs/results-v3.0.md).

## What v4.0 adds

**The Arc:** a brand, a console and a showroom. Arc runs on your machine and draws any folder
Reflex wrote, a case, a Sense or React run, or a race, as six views: the incident as the reflex
arc, a timeline where each log record travels from the attacker's call to when it could be read,
the blast radius, the queue against its caps, the gaps, and the asks.

```bash
uv run reflex console race
uv run reflex console race --export race.html
```

It is read-only and local: 127.0.0.1, a per-run token, `GET` only, no request to anywhere, and
every action is a command to copy. The
[showroom](https://danielguillaumont.github.io/reflex/) (`scripts/build_site.py`) is the same
views on the published, simulated races, with the scoreboard. See [docs/console.md](docs/console.md) and
[docs/brand.md](docs/brand.md).

## Roadmap

| Version | Theme | What it adds |
|---|---|---|
| v0.1 | Explain | Identify, Reach, Trace, Children for AWS, Entra and GitHub |
| v0.2 | Sense | Detect abuse: leaks, honey keys, machine-speed bursts, stolen sessions, LLM spend |
| v0.3 | Shadow | Reflex policies in "would have fired" mode, with a measured false-positive rate |
| v0.4 | React | Automatic, reversible containment with undo and human ratification |
| v0.5 | Heal | Rotation, proof the old credential is dead, move to short-lived credentials |
| v1.0 | The Race | Public benchmark: emulated agentic attacker against Reflex |
| v2.0 | Ahead of the Leak | Act on the leak report, contain what the attacker made, catch slow attacks, shrink credentials |
| v3.0 | Contested | Hold up against an attacker who has read Reflex: self-defence, blind spots, footholds, AI-era keys, signed releases |
| v4.0 | The Arc | A brand, Arc (a local, read-only console of six views), and a showroom of the published races |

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
