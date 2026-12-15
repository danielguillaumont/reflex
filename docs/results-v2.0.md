# Results: v2.0 Ahead of the Leak

> **Simulated. Never run against a real account.** Every number here comes from Reflex's
> synthetic organisations (`reflex corpus`) and its race (`reflex race`). Nothing has run
> against AWS, Entra or GitHub.

This page grows with each v2.0 milestone. The race results come with A6.

## Slow burn (A3): `RFX-S-008`

A recon sweep at any pace: at least 5 AWS discovery actions the credential never called before,
across 3 services, or 5 GitHub repositories it never read, within 24 hours. High when it also
comes from a network the credential never used. The example policy deactivates an AWS key on a
high sweep and asks a human about a GitHub token.

Thresholds were set on dev seeds 1 to 10 and measured on held-out seeds 111 to 120 with the
example react policy (`reflex corpus score --policy example.yaml`).

| | Dev seeds 1–10 | Held-out seeds 111–120 |
|---|---|---|
| Benign credential-days | 11,497 | 11,080 |
| False alerts, all detectors (v1.0 → v2.0) | 94 → 94 | 94 → 95 |
| False alerts from `RFX-S-008` | 0 | 1 |
| Wrong containments | 0 | 0 (see below) |
| New attack variants caught (v1.0 → v2.0) | 6/20 → 15/20 | 6/20 → 15/20 |
| Slow attacker variant caught | 5/10 | 5/10 |
| Attacker inside the runner range caught | 10/10 | 10/10 |

**One change after seeing held-out data.** The first held-out run had 1 wrong containment: on
seed 113, a person's new key, on its first day, made 5 discovery calls from home. With no history
every network is new, so the sweep was high and the example policy acted. A credential with no
history now stays medium (an alert, never an automatic action), because there is nothing to
compare its network with. This rule was changed after seeing held-out data, so the held-out
wrong-containment count for `RFX-S-008` is no longer an unseen measurement. Dev seeds were
unchanged by it.

**The one false alert left** is that same key: an alert a human reads, not an action.

**Slow attackers still missed (5/10)** were all on a person's key, in both seed sets. People
already call most discovery reads (instances, buckets, roles, functions), so the attacker's sweep
had fewer than 5 the key never made. Every slow attacker that was caught reached `would_act` with
the example policy, 22 to 55 minutes after its first call.

In the race, human-paced `aws-smash` and `github-pat` now alert against `react-v2`; with v1.0's
detectors they never did. On seeds 111 to 113, human-paced `aws-smash` is contained and nothing
it holds still works at the end. The GitHub token is an ask: v2.0 doesn't revoke tokens on its
own.

## Shrink (A4)

`react-v2-shrunk` is `react-v2` in a world where the leaked key's IAM user was shrunk before the
leak to what it had used (`reflex shrink` on its history: its CI deploy calls). Held-out race
seeds 111 to 120, 10 races per row. Objective calls are the attacker's successful calls at its
goal: secrets read, models invoked.

| Attacker | Speed | `react-v2` objective calls | `react-v2-shrunk` objective calls | Objective calls denied by Shrink | Reflex wins, shrunk |
|---|---|---|---|---|---|
| aws-smash | agentic | 50 | 0 | 355 | 10/10 |
| aws-smash | human | 30 | 0 | 112 | 1/10 |
| aws-llmjack | agentic | 209 | 0 | 3,630 | 10/10 |
| aws-llmjack | human | 76 | 0 | 1,217 | 10/10 |

With the key shrunk, no attacker reached its objective in any race: every call outside the key's
deploy work was AccessDenied, including the second key, the role assumption and every model
call. Containment still matters: a shrunk key still works for what it does normally.

**Human-paced `aws-smash` against a shrunk key alerts in only 1 of 10 races.** Its look-around is
almost all AccessDenied, and the sweep rule counts only successful calls; at human pace the burst
rule doesn't fire either. The key is never contained, though it can't do anything the deploy job
couldn't. A rule for a key that suddenly collects AccessDenied at any pace is left for after v2.0.

Only AWS keys are shrunk. Entra and GitHub races are the same as `react-v2`.
