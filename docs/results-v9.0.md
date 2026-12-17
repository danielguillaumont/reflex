# Results: v9.0 trust races

> **Simulated. Never run against a real account.** An org deploys to AWS from GitHub
> through OpenID Connect trusts at mixed reach. An attacker mints into the roles its
> way in reaches, and makes footholds. Written by `reflex race bench --release 9.0`;
> every race replays from its seed.

Seeds 111 to 120 (held out), 120 races, each 3 days: 3 attackers against 4 contenders, all meeting the same org, deploys and attacker in a seed.

| Contender | Roles reached | Attacker hours (all races) | Attacker hours per race (median) | Mints after a revoke | Footholds left at the end | Alerts on legitimate deploys | Legitimate deploys refused | Closed (median) | Races not closed |
|---|---|---|---|---|---|---|---|---|---|
| `manual` | 61 | 1,380 | 54.2 | 0 | 20 of 20 | 0 | 0 | never | 28 of 30 |
| `revoke` | 61 | 1,369 | 53.5 | 2393 | 17 of 17 | 174 | 0 | never | 30 of 30 |
| `react-v9` | 54 | 46 | 1.8 | 0 | 0 of 20 | 42 | 132 | 1.8 h | 0 of 30 |
| `narrowed` | 0 | 0 | 0.0 | 0 | 0 of 0 | 0 | 174 | 0.0 h | 0 of 30 |

Attacker hours count every hour with anything working: a role session or a foothold. Closed is from the attack until nothing works and nothing can mint again; a race the attacker reached nothing in is closed at 0. A race not closed had something working when the three days ended.

## By attacker

| Attacker | Contender | Roles reached | Attacker hours | Mints after a revoke | Footholds left | Races not closed |
|---|---|---|---|---|---|---|
| `token` | `manual` | 19 | 509 | 0 | 7 | 8 of 10 |
| `token` | `revoke` | 19 | 539 | 1028 | 5 | 10 of 10 |
| `token` | `react-v9` | 17 | 17 | 0 | 0 | 0 of 10 |
| `token` | `narrowed` | 0 | 0 | 0 | 0 | 0 of 10 |
| `scrape` | `manual` | 25 | 327 | 0 | 4 | 10 of 10 |
| `scrape` | `revoke` | 25 | 287 | 451 | 3 | 10 of 10 |
| `scrape` | `react-v9` | 22 | 13 | 0 | 0 | 0 of 10 |
| `scrape` | `narrowed` | 0 | 0 | 0 | 0 | 0 of 10 |
| `squat` | `manual` | 17 | 544 | 0 | 9 | 10 of 10 |
| `squat` | `revoke` | 17 | 543 | 914 | 9 | 10 of 10 |
| `squat` | `react-v9` | 15 | 17 | 0 | 0 | 0 of 10 |
| `squat` | `narrowed` | 0 | 0 | 0 | 0 | 0 of 10 |

## The attackers

- `token`: holds a stolen GitHub token with write to one repository, pushes a new branch and runs a workflow on it every hour, minting into every role that accepts it. It deploys from GitHub's own runners, so the off-runner alert can't see it; the new-subject alert does.
- `scrape`: reads an OIDC token out of a pull request run and exchanges it from its own network, again every 3 hours as its pull request runs. A role that has deployed pull requests before raises no new-subject alert; the off-runner alert sees the network.
- `squat`: registers `old-example`, the org's name before a rename, and mints into every role that still trusts a repository under it, every hour, from GitHub's runners.

Once a session works, the attacker makes a foothold in that role with probability 0.5, 20 to 120 minutes later: an access key, a new role, or a trust to its own owner. Each works until a person removes it.

## What the contenders do

- `manual`: 50% of attacks are reported, 12 to 48 hours in; 60 minutes later the team rotates the GitHub token and every stored key. Trusts stay as they are, and the attacker's own key, on a user it made, isn't a stored key.
- `revoke`: on each alert, 30 minutes later, revoke the role's sessions (`aws.revoke_role_sessions`, v8.0's behaviour). The trust stays open.
- `react-v9`: on an off-runner alert, revoke the role's sessions in 2 minutes (Tier 1). On that, or a high new-subject alert, a person comes 30 minutes later, runs `reflex trust map --before` and `reflex trust close` (30 minutes), and 2 people close trust by trust, 10 minutes a step: narrow, revoke, review. Every 6 hours, status and close again.
- `narrowed`: `react-v9`, with every trust already narrowed to what `reflex trust check` passes: the subjects each role deployed before, no pull requests, nothing for a repository that's gone.

## The gate (BUILD_PLAN 29.6)

`react-v9` in 30 races: 0 mints after a revoke against 2393 for `revoke`; 0 footholds left against 17; closed in 30 of 30.

## Where v9.0 still loses

- **Minutes before the close.** `react-v9` gave the attacker 46 hours across 30 races, a median of 1.8 h from the attack to closed: the log delay, the alert, the on-call and the scope come first, and until the narrowing every mint works.
- **The close narrows every trust that fails.** `reflex trust close` picks every trust that fails the check, not only the ones attacked, and narrows each to what deployed before. `react-v9` refused 132 of the org's own new branches and repositories after that, and `narrowed` 174: a new branch has to be added to the trust before it deploys. `--trust` closes only the trusts named.
- **Alerts on real deploys.** 42 alerts in the `react-v9` races were on the org's own deploys (174 with nothing narrowed): a new repository on a trust to the whole owner is high, so a person is paged. 3 `react-v9` races began their close on one of them.

## Assumed, not measured

- An org of 6 to 10 repositories and 5 to 8 roles, at least one of each reach. 3 to 6 new branches deploy in three days, and a new repository with probability 0.6.
- A role session lasts 60 minutes; CloudTrail reaches Sense 15 minutes after. The attacker arrives 6 to 24 hours in.
- When the alerts fire is computed from the rules Sense implements, with oidc.yaml listing `example-org` and GitHub's Actions ranges. The detectors are tested on their fixtures (docs/detectors.md).
- Branch protection keeps `token` off the default branch, so a trust to `main` alone holds against it.
- The org, the attackers and the responders are a model. Live: not measured.
