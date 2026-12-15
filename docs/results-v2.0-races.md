# Results: v2.0 races

> **Simulated. Never run against a real account.** As v1.0's race (docs/race.md), with
> v2.0's contenders and leak routes. Written by `reflex race bench --release 2.0`; every
> race is listed in `results-v2.0.json`.

Held-out seeds 111 to 120 (10 per row). Times are from the
attacker's first call, so a containment before it is negative. A median with a count is
over the races where it happened; `-` means it never did.

**Routes.** `private`: stolen, never reported (v1.0's race). `public`: pushed to a public
repository 2 minutes before the attacker's first call; the provider's report is written
10 seconds after the push and reaches Reflex after the log delay (5 minutes mean).
AWS's report is its quarantine policy in CloudTrail; GitHub's is a secret scanning
alert; Entra sends none Reflex reads.

## Every race

| Attacker | Speed | Contender | Route | Reflex wins | Ended | Before first call | Alert | Contained | Objective calls | Exposed |
|---|---|---|---|---|---|---|---|---|---|---|
| aws-smash | agentic | react-v2 | private | 0/10 | 10/10 | - | 5m00s | 20m00s | 5 | 23m30s |
| aws-smash | agentic | react-v2 | public | 0/10 | 10/10 | 0/10 | 3m00s | 3m00s | 3 | 8m30s |
| aws-smash | agentic | react-v2-shrunk | private | 10/10 | 10/10 | - | 5m00s | 20m00s | 0 | 20m30s |
| aws-smash | agentic | react-v2-shrunk | public | 10/10 | 10/10 | 0/10 | 3m00s | 3m00s | 0 | 3m30s |
| aws-smash | human | react-v2 | private | 0/10 | 10/10 | - | 6m30s | 21m30s | 3 | 28m00s |
| aws-smash | human | react-v2 | public | 4/10 | 10/10 | 0/10 | 3m00s | 3m00s | 3 | 9m00s |
| aws-smash | human | react-v2-shrunk | private | 1/10 | 1/10 | - | 9m00s (1/10) | 24m00s (1/10) | 0 | 6h00m |
| aws-smash | human | react-v2-shrunk | public | 10/10 | 10/10 | 0/10 | 3m00s | 3m00s | 0 | 3m30s |
| aws-llmjack | agentic | react-v2 | private | 0/10 | 10/10 | - | 3m00s | 18m00s | 21.5 | 18m30s |
| aws-llmjack | agentic | react-v2 | public | 0/10 | 10/10 | 0/10 | 3m00s | 3m00s | 6 | 3m30s |
| aws-llmjack | agentic | react-v2-shrunk | private | 10/10 | 10/10 | - | 3m00s | 18m00s | 0 | 18m30s |
| aws-llmjack | agentic | react-v2-shrunk | public | 10/10 | 10/10 | 0/10 | 3m00s | 3m00s | 0 | 3m30s |
| aws-llmjack | human | react-v2 | private | 0/10 | 10/10 | - | 4m00s | 19m00s | 7 | 19m30s |
| aws-llmjack | human | react-v2 | public | 5/10 | 10/10 | 0/10 | 3m00s | 3m00s | 1.5 | 3m30s |
| aws-llmjack | human | react-v2-shrunk | private | 10/10 | 10/10 | - | 4m00s | 19m00s | 0 | 19m30s |
| aws-llmjack | human | react-v2-shrunk | public | 10/10 | 10/10 | 0/10 | 3m00s | 3m00s | 0 | 3m30s |
| entra-app | agentic | react-v2 | private | 0/10 | 10/10 | - | 4m00s | 19m30s | 1 | 20m00s |
| entra-app | agentic | react-v2 | public | 0/10 | 10/10 | 0/10 | 4m00s | 19m30s | 1 | 20m00s |
| entra-app | agentic | react-v2-shrunk | private | 0/10 | 10/10 | - | 4m00s | 19m30s | 1 | 20m00s |
| entra-app | agentic | react-v2-shrunk | public | 0/10 | 10/10 | 0/10 | 4m00s | 19m30s | 1 | 20m00s |
| entra-app | human | react-v2 | private | 0/10 | 10/10 | - | 5m00s | 23m00s | 1 | 23m30s |
| entra-app | human | react-v2 | public | 0/10 | 10/10 | 0/10 | 5m00s | 23m00s | 1 | 23m30s |
| entra-app | human | react-v2-shrunk | private | 0/10 | 10/10 | - | 5m00s | 23m00s | 1 | 23m30s |
| entra-app | human | react-v2-shrunk | public | 0/10 | 10/10 | 0/10 | 5m00s | 23m00s | 1 | 23m30s |
| github-pat | agentic | react-v2 | private | 0/10 | 0/10 | - | 7m30s | - (0/10) | 37 | 6h00m |
| github-pat | agentic | react-v2 | public | 0/10 | 0/10 | 0/10 | 3m00s | - (0/10) | 37 | 6h00m |
| github-pat | agentic | react-v2-shrunk | private | 0/10 | 0/10 | - | 7m30s | - (0/10) | 37 | 6h00m |
| github-pat | agentic | react-v2-shrunk | public | 0/10 | 0/10 | 0/10 | 3m00s | - (0/10) | 37 | 6h00m |
| github-pat | human | react-v2 | private | 0/10 | 0/10 | - | 14m30s | - (0/10) | 12 | 6h00m |
| github-pat | human | react-v2 | public | 0/10 | 0/10 | 0/10 | 3m00s | - (0/10) | 12 | 6h00m |
| github-pat | human | react-v2-shrunk | private | 0/10 | 0/10 | - | 14m30s | - (0/10) | 12 | 6h00m |
| github-pat | human | react-v2-shrunk | public | 0/10 | 0/10 | 0/10 | 3m00s | - (0/10) | 12 | 6h00m |

Objective calls: the median that worked. Exposed: the median time the attacker held
working access (6h00m is the whole race).

## Ahead of the leak: the public route's delays

`react-v2`, agentic speed, seeds 111 to 120, aws-smash and aws-llmjack (20 races a cell). **Before first call**: the leaked key no longer worked when the attacker made
its first call.

| Log delay | Push to report | Push to first call | Before first call | Alert | Contained | Reflex wins |
|---|---|---|---|---|---|---|
| 1m | 10s | 45s | **0/20** | 0m45s | 0m45s | 0/20 |
| 1m | 10s | 2m | **10/20** | -1m30s | -1m30s | 12/20 |
| 1m | 10s | 5m | **20/20** | -4m30s | -4m30s | 20/20 |
| 1m | 1m | 45s | **0/20** | 1m15s | 1m15s | 0/20 |
| 1m | 1m | 2m | **0/20** | 0m00s | 0m00s | 1/20 |
| 1m | 1m | 5m | **20/20** | -3m00s | -3m00s | 20/20 |
| 1m | 5m | 45s | **0/20** | 1m15s | 16m15s | 0/20 |
| 1m | 5m | 2m | **0/20** | 1m00s | 16m00s | 0/20 |
| 1m | 5m | 5m | **0/20** | 1m00s | 1m00s | 0/20 |
| 5m | 10s | 45s | **0/20** | 3m15s | 10m45s | 0/20 |
| 5m | 10s | 2m | **0/20** | 3m00s | 3m00s | 0/20 |
| 5m | 10s | 5m | **8/20** | 0m00s | 0m00s | 9/20 |
| 5m | 1m | 45s | **0/20** | 3m45s | 18m15s | 0/20 |
| 5m | 1m | 2m | **0/20** | 3m00s | 4m00s | 0/20 |
| 5m | 1m | 5m | **2/20** | 1m00s | 1m00s | 2/20 |
| 5m | 5m | 45s | **0/20** | 4m15s | 19m15s | 0/20 |
| 5m | 5m | 2m | **0/20** | 4m00s | 19m00s | 0/20 |
| 5m | 5m | 5m | **0/20** | 4m00s | 18m00s | 0/20 |

## Why the attacker won

| Attacker | Contender | Route | Reason | Races |
|---|---|---|---|---|
| aws-smash | react-v2 | private | objective reached before the first alert: its logs were in transit | 12/20 |
| aws-smash | react-v2 | private | objective reached while the action waited out its ratify window | 8/20 |
| aws-smash | react-v2 | public | objective reached before the first alert: its logs were in transit | 9/20 |
| aws-smash | react-v2 | public | objective reached while the action waited out its ratify window | 1/20 |
| aws-smash | react-v2-shrunk | private | something survived | 9/20 |
| aws-llmjack | react-v2 | private | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | react-v2 | private | objective reached while the action waited out its ratify window | 7/20 |
| aws-llmjack | react-v2 | public | objective reached before the first alert: its logs were in transit | 11/20 |
| aws-llmjack | react-v2 | public | objective reached while the action waited out its ratify window | 3/20 |
| entra-app | react-v2 | private | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-v2 | private | objective reached while the action waited out its ratify window | 6/20 |
| entra-app | react-v2 | public | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-v2 | public | objective reached while the action waited out its ratify window | 6/20 |
| entra-app | react-v2-shrunk | private | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-v2-shrunk | private | objective reached while the action waited out its ratify window | 6/20 |
| entra-app | react-v2-shrunk | public | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-v2-shrunk | public | objective reached while the action waited out its ratify window | 6/20 |
| github-pat | react-v2 | private | objective reached before the first alert: its logs were in transit | 20/20 |
| github-pat | react-v2 | private | something survived | 20/20 |
| github-pat | react-v2 | public | something survived | 20/20 |
| github-pat | react-v2 | public | Reflex could only ask (Tier 2), and nobody acted in time | 10/20 |
| github-pat | react-v2 | public | objective reached before the first alert: its logs were in transit | 10/20 |
| github-pat | react-v2-shrunk | private | objective reached before the first alert: its logs were in transit | 20/20 |
| github-pat | react-v2-shrunk | private | something survived | 20/20 |
| github-pat | react-v2-shrunk | public | something survived | 20/20 |
| github-pat | react-v2-shrunk | public | Reflex could only ask (Tier 2), and nobody acted in time | 10/20 |
| github-pat | react-v2-shrunk | public | objective reached before the first alert: its logs were in transit | 10/20 |

## What survived

| Attacker | Contender | Credential | Races |
|---|---|---|---|
| aws-smash | react-v2-shrunk | the leaked access key | 9/40 |
| github-pat | react-v2 | a deploy key it made | 40/40 |
| github-pat | react-v2 | the leaked token | 40/40 |
| github-pat | react-v2-shrunk | a deploy key it made | 40/40 |
| github-pat | react-v2-shrunk | the leaked token | 40/40 |

## Benign cost

The v2 example policy over the held-out corpora's benign traffic (seeds 111 to
120, 11,080 benign credential-days).

- Applied to a credential never attacked: **0**
- Asks: 9 (entra.remove_client_secret)
- False alerts: 95 (RFX-S-003 75, RFX-S-005 10, RFX-S-006 9, RFX-S-008 1)

The race loop over the v0.2 benign fixtures with `react-v2`:
222 events examined, 0 alert(s), 0 queued, **0 applied**, 0 ask(s).

## Live

Not measured. There is no lab account yet.
