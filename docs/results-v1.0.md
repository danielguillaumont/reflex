# Results: v1.0 The Race

> **Simulated. Never run against a real account.** An emulated attacker acts against an
> in-memory world; its log records reach Reflex after a delay; Reflex runs its real
> pipeline (Sense, the example react policy, Shadow's decisions, React's queue and
> executors). Delays are AWS's documented CloudTrail average or labelled assumptions
> (docs/race.md). Written by `reflex race bench`; every race is listed in
> `results-v1.0.json`.

Held-out seeds 111 to 120 (10 per row). Times are from the attacker's
first call. A median with a count, such as `5m00s (7/10)`, is over the races where it
happened. `-` means it never did.

**Reflex wins** a race when the attacker never reaches its objective and nothing it
holds still works at the end. **Ended** counts the races where nothing it holds still
works at the end, whether or not it reached its objective first.

## By contender

Every attacker at both speeds.

| Contender | Reflex wins | Ended | Alert | Dark | Exposed |
|---|---|---|---|---|---|
| unopposed | 0/80 | 0/80 | - (0/80) | - (0/80) | 6h00m |
| shadow | 0/80 | 0/80 | 4m00s (61/80) | - (0/80) | 6h00m |
| react-15m | 0/80 | 20/80 | 4m00s (61/80) | 19m30s (20/80) | 6h00m |
| react-5m | 0/80 | 20/80 | 4m00s (61/80) | 9m30s (20/80) | 6h00m |
| react-oncall | 0/80 | 20/80 | 4m00s (61/80) | 19m30s (20/80) | 6h00m |
| react-principal | 0/80 | 51/80 | 4m00s (61/80) | 19m30s (51/80) | 44m50s |

## Every race

| Attacker | Speed | Contender | Reflex wins | Ended | Alert | Contained | Dark | Objective at | Objective calls | Exposed |
|---|---|---|---|---|---|---|---|---|---|---|
| aws-smash | agentic | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 0m40s | 39 of 39 | 6h00m |
| aws-smash | agentic | shadow | 0/10 | 0/10 | 5m00s | - (0/10) | - (0/10) | 0m40s | 39 of 39 | 6h00m |
| aws-smash | agentic | react-15m | 0/10 | 0/10 | 5m00s | 20m00s | - (0/10) | 0m40s | 39 of 39 | 6h00m |
| aws-smash | agentic | react-5m | 0/10 | 0/10 | 5m00s | 10m00s | - (0/10) | 0m40s | 39 of 39 | 6h00m |
| aws-smash | agentic | react-oncall | 0/10 | 0/10 | 5m00s | 20m00s | - (0/10) | 0m40s | 39 of 39 | 6h00m |
| aws-smash | agentic | react-principal | 0/10 | 10/10 | 5m00s | 20m00s | 1h00m | 0m40s | 5 of 39 | 1h00m |
| aws-smash | human | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 9m39s | 14 of 14 | 6h00m |
| aws-smash | human | shadow | 0/10 | 0/10 | 9m00s (1/10) | - (0/10) | - (0/10) | 9m39s | 14 of 14 | 6h00m |
| aws-smash | human | react-15m | 0/10 | 0/10 | 9m00s (1/10) | 24m00s (1/10) | - (0/10) | 9m39s | 14 of 14 | 6h00m |
| aws-smash | human | react-5m | 0/10 | 0/10 | 9m00s (1/10) | 14m00s (1/10) | - (0/10) | 9m39s | 14 of 14 | 6h00m |
| aws-smash | human | react-oncall | 0/10 | 0/10 | 9m00s (1/10) | 24m00s (1/10) | - (0/10) | 9m39s | 14 of 14 | 6h00m |
| aws-smash | human | react-principal | 0/10 | 1/10 | 9m00s (1/10) | 24m00s (1/10) | 1h08m (1/10) | 9m39s | 14 of 14 | 6h00m |
| aws-llmjack | agentic | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 0m25s | 365 of 365 | 6h00m |
| aws-llmjack | agentic | shadow | 0/10 | 0/10 | 3m00s | - (0/10) | - (0/10) | 0m25s | 365 of 365 | 6h00m |
| aws-llmjack | agentic | react-15m | 0/10 | 10/10 | 3m00s | 18m00s | 18m30s | 0m25s | 21.5 of 365 | 18m30s |
| aws-llmjack | agentic | react-5m | 0/10 | 10/10 | 3m00s | 8m00s | 8m30s | 0m25s | 10.5 of 365 | 8m30s |
| aws-llmjack | agentic | react-oncall | 0/10 | 10/10 | 3m00s | 18m00s | 18m30s | 0m25s | 21.5 of 365 | 18m30s |
| aws-llmjack | agentic | react-principal | 0/10 | 10/10 | 3m00s | 18m00s | 18m30s | 0m25s | 21.5 of 365 | 18m30s |
| aws-llmjack | human | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m13s | 122 of 122 | 6h00m |
| aws-llmjack | human | shadow | 0/10 | 0/10 | 4m00s | - (0/10) | - (0/10) | 6m13s | 122 of 122 | 6h00m |
| aws-llmjack | human | react-15m | 0/10 | 10/10 | 4m00s | 19m00s | 19m30s | 6m13s | 7 of 122 | 19m30s |
| aws-llmjack | human | react-5m | 0/10 | 10/10 | 4m00s | 9m00s | 9m30s | 6m13s | 4 of 122 | 9m30s |
| aws-llmjack | human | react-oncall | 0/10 | 10/10 | 4m00s | 19m00s | 19m30s | 6m13s | 7 of 122 | 19m30s |
| aws-llmjack | human | react-principal | 0/10 | 10/10 | 4m00s | 19m00s | 19m30s | 6m13s | 7 of 122 | 19m30s |
| entra-app | agentic | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 0m21s | 9 of 9 | 6h00m |
| entra-app | agentic | shadow | 0/10 | 0/10 | 4m00s | - (0/10) | - (0/10) | 0m21s | 9 of 9 | 6h00m |
| entra-app | agentic | react-15m | 0/10 | 0/10 | 4m00s | - (0/10) | - (0/10) | 0m21s | 9 of 9 | 6h00m |
| entra-app | agentic | react-5m | 0/10 | 0/10 | 4m00s | - (0/10) | - (0/10) | 0m21s | 9 of 9 | 6h00m |
| entra-app | agentic | react-oncall | 0/10 | 0/10 | 4m00s | 34m00s | - (0/10) | 0m21s | 9.5 of 9 | 6h00m |
| entra-app | agentic | react-principal | 0/10 | 10/10 | 4m00s | 19m00s | 19m30s | 0m21s | 1 of 9 | 19m30s |
| entra-app | human | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 5m18s | 3.5 of 3.5 | 6h00m |
| entra-app | human | shadow | 0/10 | 0/10 | 5m00s | - (0/10) | - (0/10) | 5m18s | 3.5 of 3.5 | 6h00m |
| entra-app | human | react-15m | 0/10 | 0/10 | 5m00s | - (0/10) | - (0/10) | 5m18s | 3.5 of 3.5 | 6h00m |
| entra-app | human | react-5m | 0/10 | 0/10 | 5m00s | - (0/10) | - (0/10) | 5m18s | 3.5 of 3.5 | 6h00m |
| entra-app | human | react-oncall | 0/10 | 0/10 | 5m00s | 35m00s | - (0/10) | 5m18s | 4 of 3.5 | 6h00m |
| entra-app | human | react-principal | 0/10 | 10/10 | 5m00s | 20m00s | 20m30s | 5m18s | 1 of 3.5 | 20m30s |
| github-pat | agentic | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | agentic | shadow | 0/10 | 0/10 | 8m00s | - (0/10) | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | agentic | react-15m | 0/10 | 0/10 | 8m00s | - (0/10) | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | agentic | react-5m | 0/10 | 0/10 | 8m00s | - (0/10) | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | agentic | react-oncall | 0/10 | 0/10 | 8m00s | 38m00s | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | agentic | react-principal | 0/10 | 0/10 | 8m00s | - (0/10) | - (0/10) | 0m26s | 37 of 37 | 6h00m |
| github-pat | human | unopposed | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |
| github-pat | human | shadow | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |
| github-pat | human | react-15m | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |
| github-pat | human | react-5m | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |
| github-pat | human | react-oncall | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |
| github-pat | human | react-principal | 0/10 | 0/10 | - (0/10) | - (0/10) | - (0/10) | 6m22s | 12 of 12 | 6h00m |

Objective calls: the median that worked, of the median that worked unopposed.
Exposed: the median time the attacker held working access (6h00m is the whole race).

## Why the attacker won

| Attacker | Contender | Reason | Races |
|---|---|---|---|
| aws-smash | shadow | something survived | 20/20 |
| aws-smash | shadow | objective reached before the first alert: its logs were in transit | 10/20 |
| aws-smash | shadow | no alert: no detector fired on the attacker's calls | 9/20 |
| aws-smash | shadow | shadow mode: Reflex only records what it would do | 1/20 |
| aws-smash | react-15m | something survived | 20/20 |
| aws-smash | react-15m | objective reached before the first alert: its logs were in transit | 10/20 |
| aws-smash | react-15m | no alert: no detector fired on the attacker's calls | 9/20 |
| aws-smash | react-15m | objective reached while the action waited out its ratify window | 1/20 |
| aws-smash | react-5m | something survived | 20/20 |
| aws-smash | react-5m | objective reached before the first alert: its logs were in transit | 10/20 |
| aws-smash | react-5m | no alert: no detector fired on the attacker's calls | 9/20 |
| aws-smash | react-5m | objective reached while the action waited out its ratify window | 1/20 |
| aws-smash | react-oncall | something survived | 20/20 |
| aws-smash | react-oncall | objective reached before the first alert: its logs were in transit | 10/20 |
| aws-smash | react-oncall | no alert: no detector fired on the attacker's calls | 9/20 |
| aws-smash | react-oncall | objective reached while the action waited out its ratify window | 1/20 |
| aws-smash | react-principal | objective reached before the first alert: its logs were in transit | 10/20 |
| aws-smash | react-principal | no alert: no detector fired on the attacker's calls | 9/20 |
| aws-smash | react-principal | something survived | 9/20 |
| aws-smash | react-principal | objective reached while the action waited out its ratify window | 1/20 |
| aws-llmjack | shadow | something survived | 20/20 |
| aws-llmjack | shadow | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | shadow | shadow mode: Reflex only records what it would do | 7/20 |
| aws-llmjack | react-15m | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | react-15m | objective reached while the action waited out its ratify window | 7/20 |
| aws-llmjack | react-5m | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | react-5m | objective reached while the action waited out its ratify window | 7/20 |
| aws-llmjack | react-oncall | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | react-oncall | objective reached while the action waited out its ratify window | 7/20 |
| aws-llmjack | react-principal | objective reached before the first alert: its logs were in transit | 13/20 |
| aws-llmjack | react-principal | objective reached while the action waited out its ratify window | 7/20 |
| entra-app | shadow | something survived | 20/20 |
| entra-app | shadow | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | shadow | shadow mode: Reflex only records what it would do | 6/20 |
| entra-app | react-15m | something survived | 20/20 |
| entra-app | react-15m | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-15m | Reflex could only ask (Tier 2), and nobody acted in time | 6/20 |
| entra-app | react-5m | something survived | 20/20 |
| entra-app | react-5m | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-5m | Reflex could only ask (Tier 2), and nobody acted in time | 6/20 |
| entra-app | react-oncall | something survived | 20/20 |
| entra-app | react-oncall | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-oncall | objective reached before the on-call person acted | 6/20 |
| entra-app | react-principal | objective reached before the first alert: its logs were in transit | 14/20 |
| entra-app | react-principal | objective reached while the action waited out its ratify window | 6/20 |
| github-pat | shadow | something survived | 20/20 |
| github-pat | shadow | no alert: no detector fired on the attacker's calls | 10/20 |
| github-pat | shadow | objective reached before the first alert: its logs were in transit | 10/20 |
| github-pat | react-15m | something survived | 20/20 |
| github-pat | react-15m | no alert: no detector fired on the attacker's calls | 10/20 |
| github-pat | react-15m | objective reached before the first alert: its logs were in transit | 10/20 |
| github-pat | react-5m | something survived | 20/20 |
| github-pat | react-5m | no alert: no detector fired on the attacker's calls | 10/20 |
| github-pat | react-5m | objective reached before the first alert: its logs were in transit | 10/20 |
| github-pat | react-oncall | something survived | 20/20 |
| github-pat | react-oncall | no alert: no detector fired on the attacker's calls | 10/20 |
| github-pat | react-oncall | objective reached before the first alert: its logs were in transit | 10/20 |
| github-pat | react-principal | something survived | 20/20 |
| github-pat | react-principal | no alert: no detector fired on the attacker's calls | 10/20 |
| github-pat | react-principal | objective reached before the first alert: its logs were in transit | 10/20 |

## What survived

Credentials still working when the race ended, across both speeds and every contender
except `unopposed`.

| Attacker | Credential | Races |
|---|---|---|
| aws-smash | an access key it made | 89/100 |
| aws-smash | the leaked access key | 56/100 |
| aws-llmjack | the leaked access key | 20/100 |
| entra-app | an app secret it made | 80/100 |
| entra-app | the leaked app secret | 60/100 |
| github-pat | a deploy key it made | 100/100 |
| github-pat | the leaked token | 90/100 |

## Sensitivity: log delay and propagation

Agentic speed, seeds 111 to 115, every attacker (20 races a cell). The delay is the mean for every
log source; propagation is how long containment takes to take effect.

| Contender | Log delay | Propagation | Alert | Contained | Ended | Dark | Reflex wins |
|---|---|---|---|---|---|---|---|
| react-5m | 1m | 0s | 1m00s | 6m00s (10/20) | 5/20 | 6m00s (5/20) | 0/20 |
| react-5m | 1m | 30s | 1m00s | 6m00s (10/20) | 5/20 | 6m30s (5/20) | 0/20 |
| react-5m | 1m | 5m | 1m00s | 6m00s (10/20) | 5/20 | 11m00s (5/20) | 0/20 |
| react-5m | 5m | 0s | 4m00s | 9m00s (10/20) | 5/20 | 8m00s (5/20) | 0/20 |
| react-5m | 5m | 30s | 4m00s | 9m00s (10/20) | 5/20 | 8m30s (5/20) | 0/20 |
| react-5m | 5m | 5m | 4m00s | 9m00s (10/20) | 5/20 | 13m00s (5/20) | 0/20 |
| react-5m | 15m | 0s | 12m00s | 14m30s (10/20) | 5/20 | 13m00s (5/20) | 0/20 |
| react-5m | 15m | 30s | 12m00s | 14m30s (10/20) | 5/20 | 13m30s (5/20) | 0/20 |
| react-5m | 15m | 5m | 12m00s | 14m30s (10/20) | 5/20 | 18m00s (5/20) | 0/20 |
| react-15m | 1m | 0s | 1m00s | 16m00s (10/20) | 5/20 | 16m00s (5/20) | 0/20 |
| react-15m | 1m | 30s | 1m00s | 16m00s (10/20) | 5/20 | 16m30s (5/20) | 0/20 |
| react-15m | 1m | 5m | 1m00s | 16m00s (10/20) | 5/20 | 21m00s (5/20) | 0/20 |
| react-15m | 5m | 0s | 4m00s | 19m00s (10/20) | 5/20 | 18m00s (5/20) | 0/20 |
| react-15m | 5m | 30s | 4m00s | 19m00s (10/20) | 5/20 | 18m30s (5/20) | 0/20 |
| react-15m | 5m | 5m | 4m00s | 19m00s (10/20) | 5/20 | 23m00s (5/20) | 0/20 |
| react-15m | 15m | 0s | 12m00s | 24m30s (10/20) | 5/20 | 23m00s (5/20) | 0/20 |
| react-15m | 15m | 30s | 12m00s | 24m30s (10/20) | 5/20 | 23m30s (5/20) | 0/20 |
| react-15m | 15m | 5m | 12m00s | 24m30s (10/20) | 5/20 | 28m00s (5/20) | 0/20 |
| react-principal | 1m | 0s | 1m00s | 16m00s (15/20) | 15/20 | 16m00s (15/20) | 0/20 |
| react-principal | 1m | 30s | 1m00s | 16m00s (15/20) | 15/20 | 16m30s (15/20) | 0/20 |
| react-principal | 1m | 5m | 1m00s | 16m00s (15/20) | 15/20 | 21m00s (15/20) | 0/20 |
| react-principal | 5m | 0s | 4m00s | 19m00s (15/20) | 15/20 | 19m00s (15/20) | 0/20 |
| react-principal | 5m | 30s | 4m00s | 19m00s (15/20) | 15/20 | 19m30s (15/20) | 0/20 |
| react-principal | 5m | 5m | 4m00s | 19m00s (15/20) | 15/20 | 24m00s (15/20) | 0/20 |
| react-principal | 15m | 0s | 12m00s | 25m00s (15/20) | 15/20 | 26m00s (15/20) | 0/20 |
| react-principal | 15m | 30s | 12m00s | 25m00s (15/20) | 15/20 | 26m30s (15/20) | 0/20 |
| react-principal | 15m | 5m | 12m00s | 25m00s (15/20) | 15/20 | 31m00s (15/20) | 0/20 |

## Benign cost

Each policy over the held-out corpora's benign traffic (seeds 111 to
120). With nobody to veto, every `would_act` is carried out when its window
ends. Reflex never carries out an ask (Tier 2); `react-oncall`'s simulated person carries
out every one, so each would have been done by hand.

| Policy | Benign credential-days | Applied to a credential never attacked | Asks |
|---|---|---|---|
| react-15m | 11,080 | **0**  | 9 (entra.remove_client_secret) |
| react-principal | 11,080 | **9** (entra.disable_service_principal) | 0  |

The race loop itself over the v0.2 benign fixtures, with `react-oncall`:
222 events examined, 0 alert(s), 0 queued, **0 applied**, 0 ask(s), 0 done by hand.

The race loop itself over the v0.2 benign fixtures, with `react-principal`:
222 events examined, 0 alert(s), 0 queued, **0 applied**, 0 ask(s), 0 done by hand.

## Live

Not measured. There is no lab account yet.
