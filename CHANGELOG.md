# Changelog

All notable changes to this project are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [9.0.0] - 2026-12-17

### Added

- v9.0 Trust plan: BUILD_PLAN section 29 and the research in
  [docs/landscape-v9.md](docs/landscape-v9.md).
- `reflex trust map` and `reflex trust check` (v9.0 K1). They list every AWS role and Entra
  application a GitHub token can mint into, graded by reach (any repository, a whole owner, one
  repository, or exact) and flagged for pull requests, recyclable names, repositories that no
  longer exist, a missing audience and flexible wildcards. Who minted through each trust is read
  from CloudTrail. `check` fails on a trust that is too wide and prints the narrowed trust, which
  keeps what deploys today and only removes reach. It is files only, and Reflex edits no trust.
  See [docs/trust.md](docs/trust.md).
- Sense reads GitHub web identity exchanges (v9.0 K2). The baseline learns each role's subjects.
  - `RFX-S-021`, new subject: a role minted credentials for an owner, repository or pull request
    run it never saw (high), or for a new branch of a repository it knows (medium).
  - `RFX-S-022`, off the runners: a token exchanged outside GitHub's Actions ranges and your
    runner networks (high).
  - `--oidc oidc.yaml` on `sense`, `shadow` and `react`.
  - The example policy revokes the role's sessions on `RFX-S-022` and asks a person
    (`aws.close_trust`, Tier 2) on `RFX-S-021`. No new operation.
- `reflex trust close`, `mark` and `status` (v9.0 K3).
  - Per trust, the steps in the order that holds:
    - AWS: narrow the trust policy, revoke the role's sessions, then review what they made.
    - Entra: delete the federated credential, wait out its tokens, then review.
  - `mark` refuses a step while an earlier one is open.
  - `status` exits 9 while a closed trust mints again, an older session works after the
    revoke, or the logs don't reach past the marks.
- The trust race (v9.0 K4): `reflex race bench --release 9.0` and `reflex race trust`.
  - Three attackers (`token`, `scrape`, `squat`) against four contenders (`manual`, `revoke`,
    `react-v9`, `narrowed`) over three days, seeds 111 to 120.
  - Published in `docs/results-v9.0.md` and `.json`, with the mints after a revoke, the alerts
    on the org's own deploys and the deploys a narrowed trust refuses. Simulated.
- `reflex trust map --before TIME`: the narrowed trust keeps only subjects first seen before
  the incident, so a subject the attacker used isn't kept.
- The v9.0 release gate (v9.0 K6): `tests/test_v9_gate.py`, the release notes, README,
  SECURITY.md and threat model rows.
- Arc's Trust view, key T (v9.0 K5): every trust coloured by reach, the subjects each minted for
  and which the narrowed trust keeps, and the close steps in order. On a trust race: when the
  attacker had each role, every revoke and narrowing. The showroom gains the trust race.

### Fixed

- `reflex trust close` printed `file://trust-policy.json` defanged in its command; only text from
  the logs is defanged now.

### Changed

- The showroom, rebuilt around one finding. The first screen is a heat field showing the reflex arc
  labelled with the race's moments, plus how long a stolen key kept working in the v1.0 race:
  the whole six hours unopposed, a median 45 minutes against Reflex. The honest catch sits beside
  it: the attacker still got what it came for in about a minute.
- The rest of the page:
  - large figures on one rule;
  - the four stages on the arc;
  - every way a credential gets out, with its command;
  - every race, losses included, on Arc's night ground;
  - what Reflex will never do, on an ice field.
- The page follows the light or dark setting of the reader's system, still loads nothing from
  elsewhere and runs no script. Its security policy allows one stylesheet by hash and no inline
  style.
- The README banner and docs/brand.md follow the same identity.
- Arc, restyled in the same identity, still dark:
  - the top bar is the incident's state as a colour field: heat while the attacker has access,
    ice once contained, amber to look here;
  - figures large on a coloured rule, flat panels, pill controls, sentence-case headings, and no
    grid, glow or tracked capitals;
  - on a phone, the top bar and the view rail no longer squash together.

## [8.0.0] - 2026-12-17

### Added

- v8.0 Sessions plan: BUILD_PLAN section 28 and the research in
  [docs/landscape-v8.md](docs/landscape-v8.md).
- `reflex sessions scope` (v8.0 H1): people's sign-ins, Entra audit records, the GitHub audit
  log's OAuth tokens and IAM Identity Center events, read into what each phished person's
  attacker holds: devices, methods, sessions, OAuth tokens, portal and role sessions, graded.
  Missing exports are gaps. [docs/sessions.md](docs/sessions.md).
- Signals for phished people (v8.0 H2): `RFX-S-019` phished sign-in (a first device code
  sign-in) and `RFX-S-020` a device, security info or new GitHub token after a risky sign-in.
  People's sign-ins are kept apart from credential events. `--users` on sense, shadow and react;
  two Tier 2 asks (`entra.evict_person`, `github.evict_person`) and the rules that use them.
- `reflex sessions plan`, `mark` and `status` (v8.0 H3): eviction per person and provider in
  the order that holds (device, method, sessions, password; OAuth grant, review; portal, role
  sessions). `mark` refuses a step while an earlier one is open; `status` reopens a step when
  what it switched off is used again, calls a provider without logs after its marks a gap, and
  exits 9 until it is over.
- `reflex sessions check` (v8.0 H4): fails unless an enabled Conditional Access policy blocks
  device code sign-in for all users; lists who is excluded; warns when security info or device
  registration isn't protected; prints the policy that fixes it.
- The session race (v8.0 H5): `reflex race bench --release 8.0` and `reflex race sessions`.
  A week of device code phishing against `manual`, `revoke`, `react-v8` and `blocked`;
  results in docs/results-v8.0.md, seeds 111 to 120, pinned.
- Arc's Sessions view (v8.0 H6, key 0): phished people, what the attacker holds, and the
  eviction steps in order with the next command; on a session race, how long each foothold
  worked and every time the attacker got back in. The showroom adds the session race.
- The v8.0 gate (H7): tests/test_v8_gate.py, the v8.0.0 release notes, README, versions,
  SECURITY and the threat model.

## [7.0.0] - 2026-12-17

### Added

- v7.0 Agents plan: BUILD_PLAN section 27 and the research in
  [docs/landscape-v7.md](docs/landscape-v7.md).
- `reflex agents inventory` (v7.0 G1): every agent in MCP configs, `.env` files and workflow
  steps (`agents.yaml` says which), the credentials each holds (key IDs, hashed tokens and
  fingerprints only), who can steer it, and its risks: injectable, plaintext, long-lived,
  reader, shared. See [docs/agents.md](docs/agents.md).
- `reflex agents scope` (v7.0 G2): runs of an injectable agent started by a non-member expose
  what it held (Confirmed only when the incident names the run or account), and `--host` makes
  every credential in an infected machine's agent configs Confirmed. Writes v5.0's exposure list
  for `reflex outbreak plan`.
- Sense reads GitHub's workflow-runs export (v7.0 G3). `RFX-S-017`, agent started by an
  outsider (`--agents`, `--members` on `sense`, `shadow` and `react`), and `RFX-S-018`, secret
  harvest (Secrets Manager and Systems Manager reads). The example policy and default pack
  contain an AWS key on both.
- `reflex agents harden` and `reflex agents check` (v7.0 G4): the change for every agent risk as
  a snippet (never applied), and a CI check that exits 5 while an agent is injectable or holds a
  credential in plain text.
- The agent race (v7.0 G5): `reflex race agents` and `reflex race bench --release 7.0`, in
  seconds, with `manual`, `react-v6`, `react-v7` and `hardened`. Published in
  [docs/results-v7.0.md](docs/results-v7.0.md) with its false containments and losses; pinned.
- Arc's ninth view, Agents (v7.0 G6): an inventory's agents, who can steer them and their
  risks, or an agent race with every false containment. The showroom adds the agent race's
  scoreboard and Arc on each contender.
- The v7.0 gate (G7): `tests/test_v7_gate.py`, release notes, README, versions, SECURITY and
  threat model.

## [6.0.0] - 2026-12-17

### Added

- BUILD_PLAN section 26: the v6.0 plan, Third Party, and `docs/landscape-v6.md`, the research
  behind it.
- `reflex vendor grants` (v6.0 F1): every integration in Entra, GitHub and Salesforce from the
  operator's exports, with its publisher, permissions, a reach class (admin, write, read-all,
  read, unknown), consent and last use, and two standing risks. Files only; `docs/vendor.md`.
- `reflex vendor scope` (v6.0 F2): matches a vendor advisory to the grants (by app ID,
  Confirmed; by publisher, Possible), the credentials given to the vendor and loot findings, and
  writes an outbreak list and a reach file. `outbreak plan` blocks each grant before the keys in
  what it read; outbreak mode disables a Confirmed Entra grant's service principal; `status`
  counts a disabled grant as done.
- Salesforce event logs (v6.0 F3): Sense reads exported EventLogFile CSVs; a connected app's
  rows are its events, and rows processed are kept as pulls. `RFX-S-015` flags an integration
  bulk pull, `RFX-S-016` five or more integration tokens first used from one new network.
  `reflex vendor hunt` lists log events matching an advisory's networks and user agents
  (Confirmed) and its apps in its window (Possible); it exits 5 on a Confirmed match.
- `reflex vendor loot` (v6.0 F4): searches an export of the records a grant could read (CSV,
  JSON, JSONL) for credentials intake recognises (Confirmed) and passwords after a keyword
  (Possible), keeping only key IDs, hashed tokens, fingerprints, record IDs and field names.
  Every file is checked for secrets before it is written. `loot.jsonl` works with `vendor scope
  --loot` and with `--leaks`. `intake.find_all` finds every credential in a text.
- The vendor race (v6.0 F5): `reflex race vendor` and `reflex race bench --release 6.0`.
  Simulated: `manual`, `react-v5` and `react-v6` against a breached vendor's tokens, on held-out
  seeds 111 to 120. `react-v6` blocks the Salesforce grant before rotating what it read in
  every race; keys used before it could act are published as losses
  ([results-v6.0.md](docs/results-v6.0.md)). Pinned.
- Arc's Vendor view (v6.0 F6, key 8): grants by reach with standing risks, hunt matches and
  loot from `grants.json`, `hunt.json` and `loot.jsonl`, with each missing step a gap; on a
  vendor race, how long each grant and stolen key worked. The header shows confirmed vendor
  activity. The showroom gains the vendor race's scoreboard and three race pages.
- The v6.0 release gate (F7): `tests/test_v6_gate.py` checks BUILD_PLAN 26.6. Release notes,
  README, versions, SECURITY and threat-model rows for v6.0.

## [5.0.0] - 2026-12-16

### Added

- BUILD_PLAN section 25: the v5.0 plan, Outbreak, and `docs/landscape-v5.md`, the research
  behind it.
- `reflex outbreak scope` (v5.0 E1): from an IOC and the operator's exports (workflows, runs,
  a secret inventory, AWS trust policies, lockfiles) to the graded list of credentials a
  poisoned action or package could have read. Files only. See `docs/outbreak.md`.
- Spread (v5.0 E2): npm (`npm_`) and PyPI (`pypi-`) tokens at intake, with a playbook;
  `RFX-S-013`, one GitHub credential spreading across repositories; `RFX-S-014`, five or more
  credentials reported exposed from one place within an hour.
- Waves and proof (v5.0 E3): `reflex outbreak plan` orders exposed credentials into waves,
  readers first and mutual readers together; `reflex outbreak mark` records a rotation Reflex
  can't prove; `reflex outbreak status` exits 0 only when every one is proven dead or marked and
  every foothold ask is done, 9 otherwise.
- Outbreak mode (v5.0 E4): `reflex outbreak declare` (a person, a reason, at most 48 hours, in
  the ledger with the exposure list's hash) and `end`. While declared, `reflex react` queues
  containment for the Confirmed credentials on the list, wave by wave, under `caps.outbreak`
  (per hour, 0 = off). Same Tier 1 actions and guards; no new operation. Inventories may name
  each credential's `principal`.
- The outbreak race (v5.0 E5): `reflex race bench --release 5.0` runs a simulated org through
  a poisoned action and a worm that spreads with stolen tokens and re-reads rotated values;
  `manual`, `react-v3` and `react-v5` on seeds 111 to 120. Published in `docs/results-v5.0.md`:
  react-v5 is re-stolen 0 times and every stolen credential is dead in all 10 races (median
  7.5 hours after the IOC); the others are re-stolen 128 and 70 times and never finish in 48
  hours. Simulated. `reflex outbreak plan` now also lists credentials a stolen one can read,
  as Possible.
- Arc's Outbreak view (v5.0 E6): view 7, from `exposure.json`, `plan.json`, `marks.jsonl`,
  `outbreak.json` and `prove-dead.json`, or from an outbreak race (`reflex race outbreak`):
  credentials by state, a completeness meter, the waves with commands, and the spread over
  time. The showroom adds the outbreak race's scoreboard and Arc on one race per contender.
- The v5.0 release gate (E7): `tests/test_v5_gate.py` checks BUILD_PLAN 25.6. Release notes
  in `docs/release-notes/v5.0.0.md`; README, versions, SECURITY and the threat model updated.
- README links the showroom, now live at https://danielguillaumont.github.io/reflex/.
- `docs/versions.md`: what each version added, with its commands, moved out of the README.

### Changed

- README rewritten in plain words: what Reflex is, how it works, results at a glance and
  engineering highlights.

## [4.0.0] - 2026-12-16

### Added

- BUILD_PLAN section 24: the v4.0 plan, The Arc; `docs/landscape-v4.md`, the research behind
  it; `docs/brand.md`, Reflex's brand.
- The brand (v4.0 D1): the mark, wordmark and banner in `docs/brand/`, colour and type tokens,
  the README banner, and the race replay in the brand's dark palette.
- The console's bundle and server (v4.0 D2): `reflex console FOLDER` serves one folder of
  Reflex output on 127.0.0.1, read-only, with a per-run token, a Host check and GET only;
  `--export` writes it as one self-contained file. See `docs/console.md`.
- Arc (v4.0 D3): the console's six views (Arc, Timeline, Blast, Queue, Gaps, Asks), a command
  palette and keys. Plain JavaScript and SVG, no dependencies, under 150 KB; every action is a
  command to copy.
- The showroom (v4.0 D4): `scripts/build_site.py` builds a static site from the published,
  simulated results (scoreboard, and Arc on each adversary's race); `pages.yml` deploys it from
  `main`, actions pinned by commit. See `docs/console.md`.
- The v4.0 gate (`tests/test_v4_gate.py`), release notes and README "What v4.0 adds".

### Changed

- The fake Bedrock model ID in test data and synthetic corpora is now
  `example.fake-model-v1`. Nothing reads it; every published result is unchanged.

## [3.0.0] - 2026-12-14

### Added

- BUILD_PLAN section 23: the v3.0 plan, Contested, and `docs/landscape-v3.md`, the research
  and the red team of v2.0.0 behind it.
- Self-defence (v3.0 C1), from a red team of v2.0.0:
  - **Fixed (security):** a log event with Reflex's user agent was set aside unread, so an
    attacker who copied Reflex's public user agent hid from every Sense detector. A call is now
    Reflex's own only with its user agent *and* one of its identities (`ReflexReadOnly`,
    `ReflexContain`, or `reflex sense --responder`). `RFX-S-009`, "posing as Reflex", flags the
    rest. The example policy contains on it.
  - **Fixed (security):** AWS's quarantine policy attached by anyone but AWS counted as AWS's
    exposure report and was acted on at once. It is now `RFX-S-007` at high, which waits.
  - `caps.order: severity` and `caps.reserve_critical`, so decoy alerts can't use up the caps.
  - `reflex verify --expect HEAD` catches a ledger rewritten from the start.
  - Log text in Markdown pages (alerts, playbooks, reports) is rendered inert.
  - v1.0's and v2.0's race contenders keep their release's policy, detectors and trust, so their
    published results replay unchanged (`race/policy-v2.yaml`).
- Blind spots (v3.0 C2):
  - `RFX-S-010`, defences impaired: a trail stopped, deleted or turned down, GuardDuty or
    AWS Config turned off or given a trusted IP list, model invocation logging off, flow logs
    deleted, a trail's bucket given a new policy or lifecycle (`--trail-bucket`), or GitHub
    secret scanning and audit log streaming turned off. The example policy contains at once.
  - A log source that stops while the others go on is reported as a gap.
  - `reflex logs verify`: an export checked against its CloudTrail digest files. Missing and
    altered log files and a broken digest chain are reported; signatures are not checked.
- Footholds (v3.0 C3):
  - `RFX-S-011`: access a credential leaves behind that outlives it, in AWS, Entra and
    GitHub, and burn and rotate (an identity created and deleted within 30 minutes).
  - Each foothold is a lineage child React asks a human to remove (Tier 2, never carried out).
  - Asks are kept in the state folder's `asks.json` and listed on the debt page until
    `reflex done` marks them taken; the ledger records both.
  - Held-out benign corpora (seeds 111 to 120): no false alert from `RFX-S-009` to `RFX-S-011`;
    95 false alerts in all, as in v2.0.
- AI-era credentials (v3.0 C4):
  - OpenAI, Google and Hugging Face API keys are identified at intake and fingerprinted;
    `reflex explain` writes a rotation playbook for them (`ai-key.md`, `ai-key.json`). Use is
    graded Unknown: Reflex reads no usage logs from these vendors.
  - `RFX-S-012`, fan-out: one credential used from 5 or more new networks within an hour with
    one tool. No false alert on the held-out benign corpora.
  - `reflex mcp`: a read-only MCP server over stdio for a folder of Reflex output. Log text is
    returned only inside `untrusted`, made inert.
- The contested race (v3.0 C5):
  - Six adversaries who know Reflex (`camouflage`, `framer`, `flooder`, `blinder`, `sleeper`,
    `persister`) race `react-v2` (v2.0.0's behaviour, replayed) and `react-v3`;
    `reflex race bench --release 3.0` writes the results (`docs/results-v3.0-races.md`).
  - Baseline maturity (`--maturity`, default 3 days): a network first seen lately with a tool
    the credential never used is young, not known.
  - Example policy: caps of 6 an hour and 12 a day with 3 kept for critical alerts; severity
    caps count actions on both sides of a decision's time; a critical foothold switches the key
    off (`aws-foothold-from-new-place`); a blinding call holds the whole user.
  - Fixed: the corpus scorer now feeds `RFX-S-010` and `RFX-S-011` the records they read.
- Release hardening and the v3.0 gate (v3.0 C6):
  - `.github/workflows/release.yml`: a published release's wheel and sdist are built from its
    tag, tested, attested (SLSA build provenance through `actions/attest`) and attached with
    `SHA256SUMS`. Every action is pinned by commit; nothing goes to PyPI.
  - `docs/verify-release.md`: `gh attestation verify` for each file.
  - The v3.0 gate (`tests/test_v3_gate.py`) and `docs/results-v3.0.md`.
  - The race names a decoy key from the same leak as one, not as a key the attacker made.

## [2.0.0] - 2026-12-14

### Added

- BUILD_PLAN section 22: the v2.0 plan, Ahead of the Leak, and `docs/landscape.md`, the
  research behind it.
- Lineage containment (v2.0 A1): with `follow_children: true`, acting on a credential also acts
  on what it made during the incident. New access keys are deactivated, role sessions revoked,
  an Entra app that added a secret has its service principal disabled, and GitHub deploy keys
  and webhooks are asks (`github.remove_deploy_key`, `github.remove_webhook`). Sense reads Entra
  directory audits for credentials added to apps. The default pack and the example react policy
  turn lineage on. The race gains `react-v2`; v1.0's contenders race v1.0's policy, frozen.
- Leak watch (v2.0 A2): `RFX-S-007` "credential reported exposed" fires on a provider's report,
  before any use. `--leaks` now also reads GitHub secret scanning alerts and AWS Health events,
  and Sense reads AWS attaching its `AWSCompromisedKeyQuarantine` policy in CloudTrail.
  Resolved alerts are skipped and secrets stay in memory. A policy rule can set its own
  `ratify_window`; the example policy acts on `RFX-S-007` at once (`0m`).
- Slow burn (v2.0 A3): `RFX-S-008` "recon sweep" catches an attacker looking around at any pace:
  5 AWS discovery actions over 3 services, or 5 GitHub repositories, that the credential never
  used, within 24 hours. The baseline learns each credential's discovery calls (`explored`).
  The example policy deactivates an AWS key on a high sweep and asks about a GitHub token. On
  held-out seeds, new attack variants caught rose from 6/20 to 15/20 for one more false alert
  and no wrong containment (`docs/results-v2.0.md`, which says what was changed after seeing
  held-out data). The race keeps v1.0's detectors for v1.0's contenders.
- Shrink (v2.0 A4): `reflex shrink logs/*.json` writes, for each AWS identity, what it used and
  the least-privilege IAM policy allowing exactly that, from successful calls only. Read-only:
  Reflex prints the policies and a human applies them. With `--case`, it lists what Reach found
  granted and unused. The race gains `react-v2-shrunk`, where the leaked key's user was shrunk
  before the leak: on held-out seeds no AWS attacker reached its objective (`docs/shrink.md`).
- Interop (v2.0 A5): `reflex sense --format ocsf` also writes each alert as an OCSF Detection
  Finding (`alerts.ocsf.jsonl`), and `reflex export sigma` writes Sigma rules for the detections
  one log record shows: AWS's quarantine policy, an Entra app adding a credential, a GitHub deploy
  key or webhook, and decoy keys. It lists the detectors Sigma can't express, with the reason
  (`docs/interop.md`).
- Race v2 and the v2.0 gate (v2.0 A6): leak routes (`reflex race run --route public`), where a
  key is pushed to a public repository and the provider's report reaches Reflex before or after
  the attacker's first call; contenders `react-v2` and `react-v2-shrunk`; `reflex race bench
  --release 2.0`, which publishes every race on both routes, a sweep of the public route's
  delays and the v2 policy's benign cost (`docs/results-v2.0-races.md`, `results-v2.0.json`).
  The v2.0 gate runs in CI (`tests/test_v2_gate.py`). v1.0's benchmark still reproduces.

## [1.0.0] - 2026-12-14

### Added

- BUILD_PLAN section 21: the v1.0 plan, The Race.
- `reflex race run` (v1.0 T1): one simulated race. An emulated attacker acts against an in-memory
  world; its log records reach Reflex after a delivery delay; Reflex polls them with its real
  pipeline (Sense, the example react policy, Shadow's decisions, React's queue and executors).
  Writes `race.json`. Same seed, same bytes. The race package imports nothing that can reach a
  network, and its in-memory IAM and Graph (`react/simulated.py`) check every call against the
  containment allowlist. See `docs/race.md`.
- Race attackers (v1.0 T2): `aws-smash`, `aws-llmjack`, `entra-app` and `github-pat`, each at
  `agentic` and `human` speed. They adapt: refused, they switch to credentials they made, assume
  the role again, and keep coming back. Race results add `objective_calls`, `ok_after_alert`
  and `seconds_exposed`.
- `reflex race bench` (v1.0 T3): every attacker at both speeds against every contender on
  held-out seeds 111 to 120 (480 races), a sweep over log delay and propagation (540 races), and
  the benign cost of each policy. Results in `docs/results-v1.0.md`, every race in
  `docs/results-v1.0.json`. A new contender, `react-principal`, runs the same rules but
  switches off the whole principal (`aws.deny_all_inline`, `entra.disable_service_principal`),
  with actions v0.4 already has. A race outcome now also counts as "ended" when no attacker
  credential works at the end.
- `race.html` (v1.0 T4): every race also writes a replay on one clock, with the attacker's calls,
  their records arriving and what Reflex did. It lists what the attacker got before containment
  took effect and the fate of each credential it held, and loads nothing from the network.
  `docs/race.md` gains the showcase race and what the race found; README and release notes
  for v1.0.

### Changed

- The contributor rules file is now `AGENTS.md`.

### Fixed

- `reflex race run` reused React's state from an earlier race written to the same folder, so
  the second race contained nothing. A race now refuses a folder that already holds one.
- `RFX-S-003` switched off a benign CI role session when its calls arrived before the
  AssumeRole record that made it, as CloudTrail delivers records minutes apart. The race found
  it by polling the v0.2 benign fixtures as they would be delivered. A session whose issuing
  record isn't in the logs yet is now judged by its role's earlier sessions. On held-out seeds
  111 to 120 the v0.3 results are unchanged (94 false alerts, 0 wrong containments, 60/60).

## [0.5.0] - 2026-12-12

### Added

- v0.5 Heal plan (BUILD_PLAN section 20). Read-only:
  - rotation playbooks built from who used the credential;
  - prove-dead (retest behind `--probe`, inventory and logs, graded);
  - short-lived migration recommendations (GitHub OIDC, workload identity federation, IAM
    Roles Anywhere);
  - a revocation debt page.

  Reflex never creates or deletes a credential.
- v0.5 L1 prove dead: `reflex heal verify` ([docs/heal.md](docs/heal.md)).
  - It grades three pieces of evidence: a retest of the old secret (`--probe` only), the
    provider's inventory, and use in the logs after `--cutover`.
  - Verdicts are DEAD (exit 0), POSSIBLE or UNKNOWN (exit 5), and ALIVE (exit 7).
  - The retests are STS `GetCallerIdentity`, Entra's client-credentials token endpoint (on a
    new probe-only allowlist; a token it returns is dropped unread) and GitHub `GET /user`.
  - Each retest is recorded in a hash-chained ledger as an outcome and a code only.
- v0.5 L2 rotation playbook: `reflex heal plan` and `reflex heal status`
  ([docs/heal.md](docs/heal.md)).
  - Consumers come from the logs before the incident, grouped by agent family (Entra: by
    resource), with networks named from the policy.
  - The playbook orders contain, create, deploy to each consumer, watch, delete and prove dead.
    Each step has a printed command and a read-only check.
  - `status` marks a step done only from evidence: inventory, logs, v0.4's state and the
    prove-dead result. Every check goes to a hash-chained ledger.
  - Corpus generator version 2 adds consumer labels. The log streams are byte-identical.
  - On held-out seeds 111 to 120, 579 of 579 consumers are found, with no extras
    ([docs/results-v0.5.md](docs/results-v0.5.md)).
- v0.5 L3 short-lived migration: one recommendation per consumer in the playbook
  ([docs/heal.md](docs/heal.md)).
  - GitHub Actions using an AWS key gets an OIDC provider and role trust policy; using an Entra
    secret, a federated identity credential.
  - A server using an AWS key gets IAM Roles Anywhere (trust anchor, role, profile,
    `aws_signing_helper`).
  - Everything else gets "rotate on a schedule", with the reason.
  - Every JSON document parses and uses only the documented keys (tests).
  - A consumer seen from addresses used one after another is marked as a host that moved.
- v0.5 L4 revocation debt and gate: `reflex debt` writes `debt.md` and `debt.html`
  ([docs/heal.md](docs/heal.md)).
  - It lists everything left open, oldest first: credentials that still work, containment not
    proven dead, keys left inactive, containment policies left in place, Explain children,
    secrets past `--max-age`, and open playbooks with a short-lived path.
  - It reads files only and lists what it didn't read.
  - Prove-dead results now record the credential ID the logs and v0.4 use.
  - The v0.5 gate runs in CI ([docs/results-v0.5.md](docs/results-v0.5.md)).
  - Release notes draft: [docs/release-notes/v0.5.0.md](docs/release-notes/v0.5.0.md).

### Fixed

- `docs/permissions.md` said an org owner can list fine-grained tokens. GitHub's docs say only a
  GitHub App can. v0.1 already reported the error, but the permissions table didn't say so.

## [0.4.0] - 2026-12-12

### Added

- v0.4 React plan (BUILD_PLAN section 19): Tier 1 containment carried out behind a write
  allowlist, scope, never-list, caps, a kill switch and a ratify queue, with undo for every
  action. Built and tested offline against stubbed APIs until a lab exists.
- v0.4 R1 write rails (ADR-0004):
  - Policies accept `mode: react`, which needs a `scope` (AWS accounts, Entra tenants) and a
    never-list that covers Reflex's own roles.
  - A separate containment allowlist in `safety.py` holds the Tier 1 writes and their undo
    calls, and nothing else. AWS inline policy writes are limited to Reflex's own policy
    names. The one Graph PATCH may set only `accountEnabled`.
  - `reflex react` queues each `would_act` decision without carrying it out. `reflex actions`
    lists the queue, and has `apply`, `veto`, `approve`, `undo`, `stop` and `resume`.
  - Every guard runs again when an action is carried out: kill switch, `--execute`, mode,
    target, tier, scope, never-list, caps.
  - The queue is recorded in a hash-chained ledger. Exit code 6 means an action failed or was
    refused for good.
  - No executor exists yet, so nothing can be carried out.

- v0.4 R2 AWS actions:
  - `aws.deactivate_access_key`, `aws.deny_all_inline` and `aws.revoke_role_sessions` are
    carried out under the `ReflexContain` role.
  - Each reads the target's state first. Already contained means `noop`.
  - Each makes exactly the call in BUILD_PLAN 19.5, then reads the state again to verify it.
  - Undo restores the recorded before-state, including an older `AWSRevokeOlderSessions`
    policy that was replaced.
  - Every IAM call goes to the ledger. Tested on stubbed IAM only.
  - The catalog marks the three actions verified.
- v0.4 R3 Entra action:
  - `entra.disable_service_principal` sets the app's service principal to
    `accountEnabled: false` with Graph `PATCH /v1.0/servicePrincipals(appId='…')`; undo sets
    it back. It follows the same read, apply, verify and undo steps as the AWS actions.
  - Every request goes through one guarded client: GETs pass the read-only check, and the
    PATCH passes the containment check.
  - The tenant comes only from `--entra-tenant`, never from the policy's scope.
  - Tested on httpx.MockTransport only.
- v0.4 R4 gate (`tests/test_react_gate.py`, `docs/results-v0.4.md`):
  - Every v0.2 attack fixture runs end to end against a fake account and a fake tenant.
  - Every AWS attack and an Entra decoy app are contained, then undone back to the exact state
    before.
  - The Entra secret burst and the GitHub leak end in `would_ask`, with the `az` or `curl`
    command printed for a human.
  - Time to contain is 900 s with the ratify window, and 0 s when approved at once.
  - No action is applied on benign data.
- `docs/react.md`, an example react policy (`react/example.yaml`, the default pack's rules), and
  the v0.4.0 release notes draft.
- `would_ask` decisions in `reflex react` print the exact command for a human (checked against
  the Azure CLI and GitHub REST docs).

### Changed

- The react commands now follow BUILD_PLAN 19.4:
  - `reflex react [LOGS] --apply-due --execute`;
  - top-level `reflex veto`, `reflex approve` and `reflex undo`;
  - `reflex actions [--ledger] [--stop|--resume]`.
- `reflex policy check` lists what a react policy can carry out, and where.
- The read-only allowlist guard now also runs in botocore's `before-parameter-build` hook,
  before a request is built.

## [0.3.0] - 2026-12-12

### Added

- v0.3 Shadow plan (BUILD_PLAN section 18): Reflex policies in "would have fired" mode, a
  synthetic organisation corpus with held-out seeds, and a published false-positive table.
- v0.3 H1: `reflex corpus generate` writes a month of fake activity for dozens of credentials of
  11 kinds, including innocent behaviour that looks suspicious, with 8 labelled attacks (the six
  v0.2 scenarios and two harder variants). `reflex corpus score` replays a corpus day by day and
  reports false alerts per 100 benign credential-days, recall and time to detect. The
  before-tuning table on held-out seeds is in `docs/results-v0.3.md`: 60/60 v0.2-style attacks
  caught, 4.43 false alerts per 100 credential-days (mostly CI keys on hosted runners).
- v0.3 H2: Reflex policy files (`docs/policies.md`), shadow mode only. `reflex policy check`
  explains every problem by line and key. Policies map detectors to actions from a new action
  catalog (`catalogs/actions.yaml`): tier 1 is reversible, tier 2 asks a human, and no call is
  made before v0.4. Guards: a never-list, caps, a ratify window, and suppressions that must
  expire and give a reason. A policy's `networks` (CIDR, scoped to principals) count as known
  places for the burst and new-network detectors, but never silence decoys, known leaks or
  session theft. `reflex sense` and `reflex corpus score` take `--policy`. A default pack ships
  with Reflex.
- v0.3 H3: `reflex shadow` runs Sense, applies a policy and writes `decisions.jsonl` and
  `shadow.md` (`docs/shadow.md`). Nothing is done. Each decision records the action, the log
  time it would fire and land after the ratify window, and the guard that stopped it. Guards
  apply in order: suppressions, then the never-list, then caps; tier 2 actions always end as
  "would ask". Each decision also records the blast radius learned from the baseline (days used,
  services, last benign use, machine or person). `reflex corpus score --policy` adds wrong
  containments and time to contain. The baseline now records the days each credential was
  used.
- v0.3 H4: detectors tuned on seeds 1 to 5, and later 101 to 110. Credentials seen on 5 or
  more networks roam, so a new address alone doesn't alert for them. A burst is `high` only when
  it also uses a new service or is mostly denied. First-time Bedrock use is `high` only with a
  sign of abuse, or from a new network and a new tool together. On held-out seeds 111 to 120
  with the default pack: 0.85 false alerts per 100 benign credential-days (from 4.94), 0 wrong
  containments (from 71), and 60/60 v0.2-style attacks caught (`docs/results-v0.3.md`,
  `tests/test_shadow_gate.py`). Release notes draft in `docs/release-notes/v0.3.0.md`.

## [0.2.0] - 2026-12-12

### Added

- v0.2 Sense plan (BUILD_PLAN section 17): file intake, five detectors, alerts, release gate.
- v0.2 S1: `reflex sense` reads exported logs (CloudTrail from S3, plain or gzip, and
  `lookup-events` output; Entra service principal sign-ins; the GitHub audit log as an export
  or stream; Reflex's own `timeline.jsonl`), learns a per-credential baseline of networks,
  user agents, services and regions, and lists each credential's activity in the window with
  what's new. Synthetic log files for the three bursts in `fixtures/sense`. No cloud calls.
- v0.2 S2: the first three detectors. `RFX-S-001` decoy credential used (`--honey honey.yaml`),
  `RFX-S-002` known-leaked credential used after it was found (`--leaks` with a gitleaks or
  TruffleHog JSON report; raw secrets stay in memory, GitHub tokens are matched by
  `hashed_token`), and `RFX-S-003` machine-speed burst from a network or user agent the
  credential never used. Signals go to `signals.jsonl`; `reflex sense` exits 5 when any fire.
- v0.2 S3: three more detectors. `RFX-S-004` an AWS temporary key used from a network other than
  the one its issuing STS call came from (stolen CI sessions); `RFX-S-005` a credential with no
  Bedrock history invoking models, enabling model access or turning off prompt logging
  (LLMjacking); `RFX-S-006` an established Entra app secret signing in from a new network. The
  burst rule now treats a session's issuing network as known, so CI's own fast calls stay quiet.
  Fixtures for a replayed CI session and an LLMjacking run.
- v0.2 S4: alerts. Signals for one credential within an hour of each other become one alert,
  with the highest severity, every reason, the networks, evidence IDs and the `reflex explain`
  command to run next (`--leaked-at` from the scanner's commit time when known). Written to
  `alerts.md` and `alerts.jsonl`; exit code 5 now means alerts were raised. A benign corpus
  (CI, nightly jobs, a travelling person, a Bedrock app, per-run sessions, a rotated secret, a
  release bot) raises nothing. The v0.2 gate runs in CI (`tests/test_sense_gate.py`).
  `docs/detectors.md`, `docs/results-v0.2.md` and a v0.2.0 release-notes draft.

### Fixed

- Every API detail was checked against current AWS, Microsoft and GitHub docs
  (`docs/verification.md`). Fixes from that check:
  - Entra: the Activity Log is no longer filtered by caller, which the API doesn't allow; the
    caller is matched in Reflex. Audit names are normalised (real logs use an en dash and a
    trailing space) and PIM role assignments are recognised. Retention is 30 days with P1/P2,
    7 on Free. Resource Graph api-version 2024-04-01. Key Vaults using RBAC are skipped.
  - GitHub: correct audit action names for deploy keys and Actions secrets; the fine-grained
    token revoke uses the grant ID; the credential revocation command is unauthenticated, as
    GitHub requires.
  - AWS: both CloudTrail date forms parse; streaming completion records aren't counted as
    actions; Reach notes say SimulatePrincipalPolicy includes SCPs; the Tier-0 catalog adds
    streamed Bedrock calls and records its verified date.

## [0.1.0] - 2026-12-11

Released with the release gate met on synthetic fixtures only; live lab numbers are planned
for 0.1.1 (ADR-0003). Lab Terraform now has a provider lock file.

### Added

- M8: `reflex doctor` checks each provider before an incident: identity, log sources and
  licences, CloudTrail trails, Entra P1/P2 sign-in access, GitHub Enterprise audit log access,
  and `RFX-R-007` when Reflex's own identity can write. Docs: methodology, threat model,
  findings, results, release notes draft; README with a two-minute replay demo.

- M7: GitHub personal access tokens. Identify and Trace from the org audit log searched by
  `hashed_token` (no token needed); an opt-in `--probe` asks GitHub for the owner, classic
  scopes and expiry. Reach from scopes, the owner's org role and the org's fine-grained token
  list. Children from a catalog of audit actions. Git events are always shown as a gap; no
  Enterprise Cloud means Trace is Unknown. Synthetic fixture `fixtures/burst-github`.

- M6: Entra ID client secrets. Identify the app from the secret's 3-character hint (never
  guessing when several match), its service principal, owners and the secret's dates. Reach:
  app roles resolved by name at runtime, directory roles and eligibility, Azure RBAC and Key
  Vault access policies through Resource Graph, owned apps. Trace: service principal sign-ins
  (narrowed to the secret when the key ID is present, or exactly through a Log Analytics
  workspace), directory audits, the Azure Activity Log. Children from audit and Activity Log
  catalogs. Synthetic fixture `fixtures/burst-entra`.

- M5: The Burst (AWS). Terraform lab (`lab/aws`, not yet applied), emulator that writes ground
  truth as it acts (`lab/emulate/burst_aws.py`), `reflex sanitize` for recorded fixtures,
  committed synthetic fixture `fixtures/burst-aws`, and the release gate: `reflex replay`
  scores a fixture against its `ground_truth.jsonl`. Results in `docs/results-v0.1.md`.

- M4: AWS Trace and Children. CloudTrail `LookupEvents` by access key ID in every enabled
  region (throttled to 2 requests per second per region, 90-day limit called out), sessions
  and keys the credential created are found and traced one hop, anything they created is
  listed, and each child is checked for whether it still exists. Session tokens and similar
  values CloudTrail logged are redacted before anything is kept.
- Timeline processing for every provider: responder split, leak split, never-seen networks
  and user agents, machine-speed bursts.
- Shared HTTP source for Entra and GitHub (read-only allowlist checked twice, auth headers
  never recorded), used from M6.
- The Burst (synthetic AWS): a deterministic CloudTrail story with ground truth; the replay
  test finds every attacker action and every credential it created.

### Fixed

- Markdown reports no longer HTML-escape quotes in next moves.
- The CLI writes UTF-8 on Windows consoles.

- M3: AWS Identify and Reach. Identify maps a key ID to its account (`sts:GetAccessKeyInfo`),
  enters member accounts through the `ReflexReadOnly` role only, and finds the user, status,
  owners and key age without the secret. Reach runs `SimulatePrincipalPolicy` over the Tier-0
  catalog (`catalogs/aws_tier0.yaml`), reads policy documents for resource-scoped grants
  (graded Possible) and checks assumable roles one hop out.
- Read-only by construction for AWS: an allowlist checked in `AwsSource.call` and again in a
  botocore `before-call` hook. Every call is ledgered; the responder's user agent is tagged
  `reflex/<version> case/<id>`; AssumeRole credentials are never recorded.
- Record and replay: `reflex explain --record DIR` saves responses; `reflex replay DIR` runs a
  full explanation offline. Tests can't reach a real cloud account (conftest guard).
- M2: case model (`Case`, `Identity`, `Grant`, `Event`, `Child`, `SourceCoverage`, `Finding`)
  with Confirmed / Possible / Unknown grades; hash-chained ledger that stores digests only;
  finding rules RFX-E-001 to RFX-E-006 and RFX-C-001; self-contained HTML report (strict CSP,
  all log values escaped) and Markdown report; case folder writer; `reflex verify`.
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
- BUILD_PLAN.md, AGENTS.md, SECURITY.md, ADR-0001 (read-only by construction),
  ADR-0002 (package naming).
