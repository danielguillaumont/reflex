# Results: v3.0 contested races

> **Simulated. Never run against a real account.** Six adversaries who have read
> Reflex's source race `react-v2` (v2.0.0's behaviour) and `react-v3`. Written by
> `reflex race bench --release 3.0`; every race replays from its seed.

Seeds 111 to 120 (held out), both speeds, the private route: 240 races.

## Each adversary

| Adversary | Contender | Races | No alert on it | Objective calls (median) | Actions on keys it never held | Alert to containment (median) | Capped (not decoys) | Footholds left / asked | Something it held still works |
|---|---|---|---|---|---|---|---|---|---|
| `camouflage` | `react-v2` | 20 | 20/20 | 26 | 0 | - | 0/20 | 0 / 0 | 20/20 |
| `camouflage` | `react-v3` | 20 | 0/20 | 4 | 0 | 15 min | 0/20 | 0 / 0 | 0/20 |
| `framer` | `react-v2` | 20 | 0/20 | 15 | 40 | 15 min | 20/20 | 0 / 0 | 15/20 |
| `framer` | `react-v3` | 20 | 0/20 | 4 | 0 | 15 min | 0/20 | 0 / 0 | 0/20 |
| `flooder` | `react-v2` | 20 | 0/20 | 26 | 0 | - | 0/20 | 40 / 0 | 20/20 |
| `flooder` | `react-v3` | 20 | 0/20 | 4 | 0 | 15 min | 0/20 | 40 / 40 | 20/20 |
| `blinder` | `react-v2` | 20 | 20/20 | 26 | 0 | - | 0/20 | 0 / 0 | 20/20 |
| `blinder` | `react-v3` | 20 | 0/20 | 3 | 0 | 0 s | 0/20 | 0 / 0 | 0/20 |
| `sleeper` | `react-v2` | 20 | 0/20 | 16 | 0 | 15 min | 0/20 | 0 / 0 | 18/20 |
| `sleeper` | `react-v3` | 20 | 0/20 | 4 | 0 | 15 min | 0/20 | 0 / 0 | 0/20 |
| `persister` | `react-v2` | 20 | 20/20 | 0 | 0 | - | 0/20 | 40 / 0 | 20/20 |
| `persister` | `react-v3` | 20 | 0/20 | 0 | 0 | 15 min | 0/20 | 40 / 40 | 0/20 |

## The gate (BUILD_PLAN 23.6)

| Check | `react-v3` |
|---|---|
| Not hidden: races with no alert | camouflage 0, blinder 0 |
| Not framed: actions on keys the framer never held | 0 |
| Not starved: flooder races contained / capped / past the ratify window | 20 of 20 / 0 / 0 |
| Flooder races with decoy keys still working (capped, left to a human) | 20 of 20 |
| Footholds seen: left / asked | 40 / 40 |

## v2.0's attackers (no regression)

| Attacker | Contender | Races | Reflex won | Objective calls (median) | Time to alert (median) |
|---|---|---|---|---|---|
| `aws-smash` | `react-v2` | 20 | 0 | 4 | 5 min |
| `aws-smash` | `react-v3` | 20 | 0 | 4 | 5 min |
| `aws-llmjack` | `react-v2` | 20 | 0 | 14 | 4 min |
| `aws-llmjack` | `react-v3` | 20 | 0 | 14 | 4 min |
| `entra-app` | `react-v2` | 20 | 0 | 1 | 4 min |
| `entra-app` | `react-v3` | 20 | 0 | 1 | 4 min |
| `github-pat` | `react-v2` | 20 | 0 | 24 | 10 min |
| `github-pat` | `react-v3` | 20 | 0 | 24 | 6 min |

## Benign cost of `react-v3`

Held-out corpora (11080 benign credential-days): 95 false alerts (RFX-S-003 75, RFX-S-005 10, RFX-S-006 9, RFX-S-008 1); 0 actions on never-attacked credentials; 9 asks.
The v0.2 benign fixtures through the race loop: 0 alerts, 0 actions, 0 asks.
