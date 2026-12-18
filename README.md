# Reflex

<p align="center"><img src="docs/brand/banner.svg" alt="Reflex: the hand off the hot stove" width="100%"></p>

<p align="center">
<a href="https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml"><img src="https://github.com/danielguillaumont/reflex/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
<a href="https://github.com/danielguillaumont/reflex/releases/latest"><img src="https://img.shields.io/github/v/release/danielguillaumont/reflex" alt="latest release"></a>
<img src="https://img.shields.io/badge/python-3.12-blue" alt="Python 3.12">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

<p align="center">
<b><a href="https://danielguillaumont.github.io/reflex/">Showroom</a></b> ·
<a href="#try-it-in-two-minutes">Try it</a> ·
<a href="#how-it-works">How it works</a> ·
<a href="#engineering-highlights">Highlights</a> ·
<a href="docs/versions.md">Every version</a>
</p>

**Reflex is an open-source tool that responds when a cloud password leaks.**

Companies run on cloud keys: access keys for AWS, app secrets for Microsoft Entra, tokens for
GitHub. They leak all the time, pasted into code, left in a log, stolen from a laptop. Once one
is out, an attacker can use it within minutes, and most leaked keys are never switched off.
GitGuardian found that 64% of valid secrets leaked in 2022 still worked in 2026.

Your hand leaves a hot stove before your brain feels the pain. Reflex gives your cloud the same
reflex:

1. **It notices** the key being abused, by reading the logs you already keep.
2. **It switches the key off** straight away, with a move that can be undone and a window for
   a human to say no.
3. **It explains** what happened: whose key it was, what it could reach, what the attacker did
   and what it left behind.
4. **It helps you fix it** for good, and proves the old key is dead.

And when a poisoned GitHub Action or package steals **every** key in your pipelines at once,
Reflex finds all of them, rotates them in an order the attacker can't steal back, and proves
when the outbreak is over.

And when a vendor you trusted is breached and its tokens into your Salesforce, Microsoft or
GitHub go with it, Reflex lists what every third party holds, sees those tokens pulling your
data, finds the keys in what was taken before the attacker uses them, and blocks each grant
before rotating what it could read.

And when an AI agent holds your keys, Reflex lists every agent, what it holds and who can steer
it, alerts when a stranger starts one or a key starts harvesting secrets, and prints the change
that stops anyone outside your org from steering it.

And when a person is phished with a device code instead, Reflex lists what the attacker holds in
Entra, GitHub and AWS, evicts it in the order that holds (the device before the password reset)
and proves from the logs that it's over.

And when there is no key at all because your deploys trust GitHub, Reflex lists every role a
GitHub token can mint into, alerts when a repository the role never saw mints or a token is
traded off the runners, and closes the trust before revoking what it minted.

> **Honest status:** v9.0.0 is released. Reflex has **never been run against a real account**.
> Everything is tested against fake, simulated cloud accounts, and every number in this repo
> comes from that simulation. Live results are marked "not measured".

## See it

**[Open the showroom](https://danielguillaumont.github.io/reflex/)**. It is a live site with no
install. Six simulated attackers race against Reflex, and you can open each race in **Arc**,
Reflex's console:

- **Arc:** the incident from leak, to first use, to alert, to containment.
- **Timeline:** every attacker move, and the minutes before its log could be read.
- **Blast radius:** the leaked key and everything the attacker made with it.
- **Queue, gaps and asks:** what Reflex did, what it couldn't see, and what needs a human.
- **Outbreak:** many keys stolen at once, wave by wave, until every one is dead.
- **Vendor:** what each third party holds, and how long each stolen grant and key worked.
- **Agents:** each AI agent, who can steer it, and how long each credential stolen through it
  worked.

## Try it in two minutes

No cloud account needed. You need [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/danielguillaumont/reflex && cd reflex
uv sync

# Investigate a fake leaked AWS key
uv run reflex replay fixtures/burst-aws

# Race an attacker against Reflex, then watch it in Arc
uv run reflex race run --attacker flooder --contender react-v3 --seed 111 --out race
uv run reflex console race

# Scope a fake supply-chain outbreak: which secrets did the poisoned action read?
uv run reflex outbreak scope --ioc fixtures/outbreak/example/ioc.yaml \
  --workflows fixtures/outbreak/example/workflows --runs fixtures/outbreak/example/runs.json \
  --inventory fixtures/outbreak/example/inventory.yaml --out outbreak
```

The first command prints a verdict and writes an HTML report:

```
AKIA…MPLE belongs to IAM user legacy-ci-deployer in 111111111111. ACTIVE.
Reach: 3 Tier-0 permission(s) (iam:CreateAccessKey, secretsmanager:GetSecretValue, sts:AssumeRole).
After the leak (10:02 UTC): 31 call(s) from 2 new network(s), 3 created.
Report: cases/RFX-20261211-0a0a/report.html
```

## How it works

```mermaid
flowchart LR
    L[Key leaks] --> S[Sense<br/>reads the logs,<br/>spots the abuse]
    S --> R[React<br/>switches the key off,<br/>reversibly]
    R --> E[Explain<br/>whose key, what it reached,<br/>what it did]
    E --> H[Heal<br/>rotate it, prove<br/>the old one dead]
    R -. undo, veto .-> Human((Human))
    E --> Human
    H --> Human
```

| Step | Command | In plain words |
|---|---|---|
| Sense | `reflex sense` | Learns what each key normally does, then raises an alert when it does something new: a burst of calls from a new place, a decoy key touched, logging switched off |
| React | `reflex react` | Switches the key off after a short window a human can veto. Every action has an undo. Anything that can't be undone goes to a human |
| Explain | `reflex explain` | Writes a report: whose key it is, what it can reach, everything it did and everything it created |
| Heal | `reflex heal` | A step-by-step plan to replace the key, then proof the old one no longer works |
| Outbreak | `reflex outbreak` | Many keys stolen at once by a poisoned action or package: finds every one, rotates readers first so nothing is stolen back, and says when it is over |
| Vendor | `reflex vendor` | A breached vendor's tokens: lists every third party's grants and reach, hunts its tokens in your logs, finds the keys in what was taken, and scopes it all for the outbreak plan |
| Agents | `reflex agents` | AI agents holding keys: lists who can steer each one and what it holds, scopes an injection or an infected laptop, and prints the fix for each risk |
| Sessions | `reflex sessions` | A phished person: what the attacker holds (devices, methods, sessions, OAuth tokens), the eviction steps in order, proof it's over, and a check that device code sign-in is blocked |
| Trust | `reflex trust` | Deploys that trust GitHub instead of a key: every role a GitHub token can mint into, graded by reach, a check for the wide ones, and the close in order (narrow, revoke, review) with proof |
| See | `reflex console` | Arc: all of the above as a local, read-only console |
| Test | `reflex race` | Races simulated attackers against Reflex and publishes every result, losses included |

It covers **AWS**, **Microsoft Entra** and **GitHub**. It also recognises OpenAI, Google and
Hugging Face API keys and npm and PyPI tokens, and writes a rotation plan for them.

## Results at a glance

**The trust race (v9.0).** Three days against a simulated org whose deploys trust GitHub. A
stolen GitHub token runs a workflow on a new branch, a token read out of a pull request run is
traded from elsewhere, or someone registers the org's old name. 30 races each:

| Response | Mints after a revoke | Footholds left | Closed (median) |
|---|---|---|---|
| Rotate the GitHub token and stored keys | 0 | 20 of 20 | never (28 of 30 races) |
| Revoke the role's sessions; the trust stays | 2,393 | 17 of 17 | never (30 of 30 races) |
| **v9.0: narrow the trust, then revoke, then review** | **0** | **0 of 20** | **1.8 h** |

Revoking while the trust stays open is minted around within the hour. A narrowed trust also
refused 132 of the org's own new deploys until a person added them, published as a cost. See
[docs/results-v9.0.md](docs/results-v9.0.md).

**The session race (v8.0).** A week of device code phishing against a simulated org. A person who
approves the attacker's code hands over a session; the attacker registers a device whose token
outlives a password reset, and reaches GitHub and AWS through single sign-on. Ten races each:

| Response | Back in after a revoke or reset | Footholds left | Everyone evicted (median) |
|---|---|---|---|
| The person reports it; the helpdesk resets the password | 14 | 82 of 84 | never (10 of 10 races) |
| Revoke sessions, then reset the password | 46 | 75 of 81 | never (9 of 10 races) |
| **v8.0: scope, then evict in the order that holds** | **0** | **0 of 80** | **7.5 h** |

Revoking and resetting leaves the device, and the device walks back in. v8.0 still raised 15
alerts on people using device code for real, published as a loss. See
[docs/results-v8.0.md](docs/results-v8.0.md).

**The agent race (v7.0).** An attacker steers a simulated org's AI agent with a comment or a pull
request. Within seconds it uses the agent's AWS key, reads every secret it can and leaves
footholds. Strangers start the same agents all day, for good reasons. Ten races each:

| Response | Credentials stolen | False containments | Everything stolen dead (median) |
|---|---|---|---|
| Rotate when the theft is reported | 87 | 0 | never (6 of 10 races) |
| v6.0's React: contain a key once it is used | 87 | 0 | 166 min |
| **v7.0: also contain when an outsider starts an agent** | **37** | **81** | **51 min** |
| **v7.0 after `reflex agents harden`** | **24** | **0** | **55 min** |

Acting on who started a run stops most thefts, and also switches off keys nobody stole. Gating
the agents removes those false containments. See [docs/results-v7.0.md](docs/results-v7.0.md).

**The vendor race (v6.0).** A vendor is breached and its tokens into a simulated company go with
it. The attacker pulls Salesforce, searches what it took for keys and uses them within minutes;
the vendor gives notice days later. Ten races each:

| Response | Records taken (median) | Keys from the loot used | Everything dead |
|---|---|---|---|
| Act on the vendor's notice | 365,845 | 55 of 55 | never |
| v5.0's React, plus the same people | 365,845 | 55 of 55 | never (9 of 10 races) |
| **v6.0: Salesforce logs, grants blocked, loot first** | **62,175** | **36 of 55** | **5.2 hours after the theft (median)** |

v6.0 still loses the keys used in the first hours: Salesforce's event logs arrive hourly. See
[docs/results-v6.0.md](docs/results-v6.0.md).

**The outbreak race (v5.0).** A poisoned action runs in a simulated company's pipelines and a
worm spreads with the keys it steals. When a key is rotated while something stolen can still
read it, the worm takes the new value too. Ten races each:

| Response | New values stolen again | Every stolen key dead |
|---|---|---|
| Rotate from a list, by hand | 128 | never, within 48 hours |
| v3.0's alerts, plus the same people | 70 | never, within 48 hours |
| **v5.0: waves, readers first, outbreak mode** | **0** | **7.5 hours after the advisory (median)** |

See [docs/results-v5.0.md](docs/results-v5.0.md).

**The contested race (v3.0).** These are simulated races against six attackers who have read Reflex's source code, 20 races
each. They compare v3.0 with v2.0.0's behaviour.

| The attacker tries to | v2.0.0 | v3.0 |
|---|---|---|
| Hide by copying Reflex's own fingerprint | 0 of 20 races caught | **20 of 20** |
| Trick Reflex into switching off innocent keys | 40 wrong actions | **0** |
| Flood Reflex with decoys to hide the real key | real key never contained | **contained in 20 of 20** |
| Turn off logging, then work in the dark | 0 of 20 caught | **20 of 20** |

On 11,080 days of normal activity across held-out simulated companies, v3.0 switched off
**0** innocent keys. The attacker still reaches its goal in 91 of v3.0's 120 races, because logs
take minutes to arrive. That loss is published too. See
[docs/results-v3.0.md](docs/results-v3.0.md).

## Engineering highlights

- **Safe by construction.** Reflex is read-only by default. A cloud call that would change
  something is blocked before it leaves the machine, by an allowlist checked in tests. The one
  exception is reversible containment, and it needs an explicit mode, a scope and
  `--execute`. See [ADR-0004](docs/adr/0004-reversible-containment-by-construction.md).
- **Secrets never touch disk.** A leaked secret lives in memory only. Reflex keeps a
  fingerprint and its first and last four characters.
- **Graph-ordered rotation.** In an outbreak, Reflex builds a graph of which stolen
  credential can read which, and rotates in the graph's strongly connected components, readers
  first. A test checks every rotation in the race: none ever has a live reader.
- **Adversarial testing.** v3.0 was red-teamed by six emulated attackers who know how Reflex
  works. Two real security bugs were found and fixed.
- **Honest measurement.** Claims are graded Confirmed, Possible or Unknown. A missing log is
  reported as a gap, never as "no activity". Benchmarks are deterministic and pinned by hash,
  so every published number can be reproduced byte for byte.
- **A secure local web app.** Arc binds to localhost with a per-run token. It refuses
  DNS-rebinding and cross-site requests and answers only `GET`. Its Content Security Policy
  blocks injected script. It has no npm and no external requests, in under 150 KB.
- **Supply chain.** Releases are built by GitHub Actions from the tag and signed with build
  provenance ([verify one](docs/verify-release.md)). Every action is pinned by commit, and
  gitleaks runs on every push.
- **Quality.** Over 1,200 tests, strict mypy, ruff, and CI on Linux and Windows. A written
  [threat model](docs/threat-model.md) covers attacks on Reflex itself.

**Built with:** Python 3.12, Typer, Pydantic, boto3, httpx, Jinja2, pytest, mypy, ruff, uv,
GitHub Actions, and plain JavaScript and SVG for the console.

## Versions

| Version | Theme | What it added |
|---|---|---|
| v0.1 | Explain | Whose key, what it can reach, what it did, what it made |
| v0.2 | Sense | Detects abuse from the logs |
| v0.3 | Shadow | Shows what Reflex *would* do, with a measured false-alarm rate |
| v0.4 | React | Automatic, reversible containment, with undo |
| v0.5 | Heal | Rotation plans, and proof the old key is dead |
| v1.0 | The Race | A public benchmark: simulated attacker against Reflex |
| v2.0 | Ahead of the Leak | Acts on leak reports, and contains what the attacker made |
| v3.0 | Contested | Holds up against an attacker who has read the source; signed releases |
| v4.0 | The Arc | A brand, the Arc console, and the showroom |
| v5.0 | Outbreak | Many keys stolen at once: scope, waves, outbreak mode, proof it's over |
| v6.0 | Third Party | A breached vendor's tokens: grants, Salesforce pulls, loot, the vendor race |
| v7.0 | Agents | AI agents holding keys: inventory, injection scope, two detectors, hardening, the agent race |
| v8.0 | Sessions | Phished people: scope, two detectors, eviction in order with proof, the device code check, the session race |
| v9.0 | Trust | Keyless deploys: map and check GitHub trusts, two detectors, the close in order with proof, the trust race |

Details and commands for each: [docs/versions.md](docs/versions.md) · release notes:
[docs/release-notes/](docs/release-notes/) · the full plan: [BUILD_PLAN.md](BUILD_PLAN.md).

More: [permissions](docs/permissions.md) · [methodology](docs/methodology.md) ·
[detectors](docs/detectors.md) · [threat model](docs/threat-model.md) ·
[console](docs/console.md) · [brand](docs/brand.md) · [lab](lab/README.md) ·
[fixtures](fixtures/README.md)

## Development

```bash
uv sync
uv run pytest
uv run ruff check && uv run mypy src tests scripts lab
uv run pre-commit install
```

The package is `reflex-responder` (imported as `reflex_responder`), so it doesn't clash with the
unrelated Reflex web framework. See [ADR-0002](docs/adr/0002-package-naming.md). Contributor
rules are in [AGENTS.md](AGENTS.md).

## Author

Built by **Daniel Guillaumont** ([@danielguillaumont](https://github.com/danielguillaumont)).

## License

[MIT](LICENSE)
