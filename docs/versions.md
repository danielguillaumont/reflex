# Reflex, version by version

What each release added, with the commands it brought. The [README](../README.md) has the short
version; each release's notes are in [release-notes/](release-notes/). Every number here is
simulated or from synthetic data: Reflex has never been run against a real account.

## v0.1: Explain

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

## v0.2: Sense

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
[detectors.md](detectors.md) and [results-v0.2.md](results-v0.2.md).

## v0.3: Shadow

Before Reflex is allowed to switch off a key (v0.4), it has to show its working. A
[policy file](policies.md) says which alerts would lead to which containment action, with
guards: a never-list, caps, a ratify window and expiring suppressions. `reflex shadow` records
what Reflex **would** have done and what it would have broken. It changes nothing.

```bash
uv run reflex policy check
uv run reflex shadow fixtures/sense/*.json \
  --honey fixtures/sense/inputs/honey.yaml --leaks fixtures/sense/inputs/leaks.gitleaks.json
```

On ten synthetic organisations held out from tuning (11,080 benign credential-days), the default
policy would have switched off **0** benign credentials. It raised 0.85 false alerts per 100
credential-days and caught 60/60 v0.2-style attacks. See [shadow.md](shadow.md),
[corpus.md](corpus.md) and [results-v0.3.md](results-v0.3.md).

## v0.4: React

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
real account yet.** See [react.md](react.md) and
[results-v0.4.md](results-v0.4.md).

## v0.5: Heal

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
extras. **Nothing has run against a real account yet.** See [heal.md](heal.md) and
[results-v0.5.md](results-v0.5.md).

## v1.0: The Race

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
keeps working access, and how much it gets. See [race.md](race.md) and
[results-v1.0.md](results-v1.0.md).

## v2.0: Ahead of the Leak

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
[results-v2.0.md](results-v2.0.md).

## v3.0: Contested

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
[results-v3.0.md](results-v3.0.md).

## v4.0: The Arc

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
views on the published, simulated races, with the scoreboard. See [console.md](console.md) and
[brand.md](brand.md).

## v5.0: Outbreak

**Outbreak:** when a poisoned GitHub Action or package reads every secret in your pipelines at
once. Reflex lists what each poisoned job could read, rotates readers first so nothing stolen
can read the new values, contains what it can before anyone uses it, and says when it is over.

```bash
uv run reflex outbreak scope --ioc ioc.yaml --workflows workflows/ --runs runs.json \
  --inventory inventory.yaml --out outbreak/
uv run reflex outbreak plan --dir outbreak/ --inventory inventory.yaml --reach reach.yaml
uv run reflex outbreak declare outbreak/ --state .reflex --expires 12h --reason "advisory"
uv run reflex outbreak mark CREDENTIAL --reason "rotated" --dir outbreak/
uv run reflex outbreak status --dir outbreak/ --heal heal/
uv run reflex race bench --release 5.0 --out race-bench-v5
```

- **Scope:** referenced secrets, `GITHUB_TOKEN`, `toJSON(secrets)`, `secrets: inherit` and OIDC
  roles, per poisoned run; a job pinned to a good commit is not affected; missing inputs are
  gaps.
- **Spread:** npm and PyPI tokens at intake; `RFX-S-013` (one GitHub credential across three or
  more repositories in an hour) and `RFX-S-014` (five or more credentials exposed from one
  place).
- **Waves and proof:** a reader graph rotated in strongly connected components, readers first;
  `status` exits 9 until everything is proven dead or marked.
- **Outbreak mode:** declared on the command line for at most 48 hours, ledgered, under its own
  cap; no new operation.
- **Arc:** a seventh view, Outbreak, and the outbreak race on the showroom.

In the simulated outbreak race, `react-v5` had no rotated value stolen again in 10 of 10 races
and every stolen credential dead in a median 7.5 hours; rotating from a list had 128 values
stolen again and never finished within 48 hours. See [results-v5.0.md](results-v5.0.md).

## v6.0: Third Party

**Third Party:** when a vendor holding OAuth tokens into your tenant is breached. Reflex lists
every third party's grants and what they reach, finds the vendor's tokens in your logs, searches
what was taken for credentials, and plans the response so each grant is blocked before anything
it read is rotated.

```bash
uv run reflex vendor grants --entra entra/ --entra-tenant TENANT --github installs.json \
  --salesforce oauth.json --out vendor/
uv run reflex vendor hunt logs/*.csv --advisory advisory.yaml --out vendor/
uv run reflex vendor loot --export salesforce-export/ --out vendor/
uv run reflex vendor scope --advisory advisory.yaml --grants vendor/ --loot vendor/ --out outbreak/
uv run reflex outbreak plan --dir outbreak/ --reach outbreak/reach.yaml
uv run reflex race bench --release 6.0 --out race-bench-v6
```

- **Grants:** Entra service principals and grants, GitHub App installations and Salesforce
  connected apps, classed by reach and owner, with standing risks; a missing export is a gap.
- **Scope:** an advisory's apps by ID or name are Confirmed, by publisher only Possible; written
  in the v5.0 format, so the outbreak plan, mode and status work unchanged; no new operation.
- **Pulls:** Salesforce event log files in Sense; `RFX-S-015` (bulk pull) and `RFX-S-016`
  (integration sweep); `reflex vendor hunt` against an advisory's networks and user agents.
- **Loot:** every credential in an export of what was taken, keeping only key IDs, hashed tokens
  and fingerprints; works with `--leaks`.
- **Arc:** an eighth view, Vendor, and the vendor race on the showroom.

In the simulated vendor race, `react-v6` blocked each grant before rotating what it read in 10
of 10 races and had everything dead in a median 5.2 hours; 36 keys from the loot were used
before it could act, published as a loss. Acting on the vendor's notice never finished. See
[results-v6.0.md](results-v6.0.md).

## v7.0: Agents

**Agents:** when an AI agent holds your keys. Reflex lists every agent in MCP configs, `.env`
files and workflows, what each holds and who can steer it, turns an injection or an infected
machine into the outbreak list, alerts on an outsider starting an agent and on a key harvesting
secrets, and prints the change that removes each risk.

```bash
uv run reflex agents inventory --configs configs/ --workflows workflows/ \
  --agents agents.yaml --inventory inventory.yaml --reach reach.yaml --out agents/
uv run reflex agents harden --agents agents/ --out agents/
uv run reflex agents check --agents agents/
uv run reflex agents scope --agents agents/ --runs runs.json --members members.json \
  --incident incident.yaml --reach reach.yaml --out outbreak/
uv run reflex sense trail.json runs.json --agents agents/ --members members.json
uv run reflex race bench --release 7.0 --out race-bench-v7
```

- **Inventory:** a step is an agent only when `agents.yaml` names its action or model secret;
  held credentials by key ID, hashed token or fingerprint; who can steer it from its triggers
  and any `author_association` gate; risks injectable, plaintext, long-lived, reader, shared.
- **Scope:** a non-member's run of an injectable agent exposes what it held, Confirmed only when
  the incident names the run or account; an infected machine's configs are Confirmed; written
  in the v5.0 format.
- **Signals:** `RFX-S-017` (agent started by an outsider) and `RFX-S-018` (secret harvest); the
  example policy contains an AWS key on both.
- **Harden:** a snippet per risk, never applied; `agents check` fails CI on injectable or
  plaintext.
- **Arc:** a ninth view, Agents, and the agent race on the showroom.

In the simulated agent race, `react-v7` cut the credentials stolen from 87 to 37 across 10 races
and had everything stolen dead in a median 51 minutes, but switched off 81 keys nobody had
stolen, published as a loss. After `reflex agents harden` there were no false containments and
24 credentials stolen. See [results-v7.0.md](results-v7.0.md).

## v8.0: Sessions

**Sessions:** when a person is phished with a device code rather than a key leaked. Reflex lists
what the attacker may hold in Entra, GitHub and IAM Identity Center, alerts on the phished
sign-in and what follows it, evicts in the order that holds and proves it from the logs after,
and checks that device code sign-in is blocked.

```bash
uv run reflex sessions scope signins.json audit.json github-audit.jsonl cloudtrail.json \
  --users users.json --incident incident.yaml --out sessions/
uv run reflex sessions plan --dir sessions/
uv run reflex sessions mark 1 --reason "deleted the device" --dir sessions/
uv run reflex sessions status after/*.json --users users.json --dir sessions/
uv run reflex sessions check --ca conditional-access.json
uv run reflex sense signins.json audit.json --users users.json
uv run reflex race bench --release 8.0 --out race-bench-v8
```

- **Scope:** devices, methods, sessions, GitHub OAuth tokens, Identity Center portal and role
  sessions; Confirmed from an incident network or a device name matching the incident's
  pattern, Possible when only in time; nothing Confirmed without an incident.
- **Signals:** `RFX-S-019` (phished sign-in) and `RFX-S-020` (foothold after a risky sign-in);
  the example policy asks a person to evict (Tier 2).
- **Evict:** device, method, sessions, password; OAuth grant, review; portal, role sessions.
  `mark` refuses out of order; `status` reopens what is used again and exits 9 until it is over.
- **Check:** exit 5 unless an enabled Conditional Access policy blocks device code for all users;
  prints the fixing policy.
- **Arc:** a tenth view, Sessions (key 0), and the session race on the showroom.

In the simulated session race, revoking sessions and resetting the password let the attacker
back in 46 times across 10 races and left 75 footholds; `react-v8` let it back in none and left
none, with everyone evicted in a median 7.5 hours, but raised 15 alerts on people using device
code for real, published as a loss. See [results-v8.0.md](results-v8.0.md).

## v9.0: Trust

**Trust:** when the credential isn't a key but a trust, because the deploy uses OpenID Connect.
Reflex lists every AWS role and Entra application a GitHub token can mint into, fails the wide
ones, alerts on a subject a role never saw and a token traded off the runners, and closes the
trust before revoking what it minted, proving it from the logs after.

```bash
uv run reflex trust map cloudtrail.json signins.json --aws roles.json --entra entra.json \
  --repos repos.json --before 2026-12-07T09:00:00Z --out trust/
uv run reflex trust check --dir trust/
uv run reflex trust close cloudtrail.json --dir trust/
uv run reflex trust mark 1 --reason "narrowed the trust policy" --dir trust/
uv run reflex trust status later-cloudtrail.json --dir trust/
uv run reflex sense cloudtrail.json --oidc oidc.yaml
uv run reflex race bench --release 9.0 --out race-bench-v9
```

- **Map:** reach (any, owner, repo, exact, unknown) and flags (pull requests, by name, a
  repository that's gone, no audience, wildcards); who minted, from the logs; the narrowed
  condition, which only removes reach. `--before` keeps the attacker's subject out of it.
- **Check:** exit 5 on a trust open to any repository or an owner, pull requests, or a
  repository that's gone; prints the narrowed condition. Never edits a trust.
- **Signals:** `RFX-S-021` (new subject) and `RFX-S-022` (exchanged off the runners, with
  `--oidc`); the example policy revokes the role's sessions on `RFX-S-022` (Tier 1, since v0.4)
  and asks a person to close the trust on `RFX-S-021` (Tier 2).
- **Close:** AWS: narrow, revoke, review; Entra: delete the credential, wait out its tokens,
  review. `mark` refuses out of order; `status` exits 9 on a re-mint, an older session used after
  the revoke, or a gap.
- **Arc:** an eleventh view, Trust (key T), and the trust race on the showroom.

In the simulated trust race, revoking the role's sessions with the trust open was minted around
2,393 times across 30 races and never closed; `react-v9` let nothing mint after a revoke, left no
foothold and closed every race in a median 1.8 hours, but refused 132 of the org's own new
deploys and raised 42 alerts on them, published as a cost. See [results-v9.0.md](results-v9.0.md).
