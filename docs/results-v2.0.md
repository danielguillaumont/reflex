# Results: v2.0 Ahead of the Leak

> **Simulated. Never run against a real account.** Every number here comes from Reflex's
> synthetic organisations (`reflex corpus`) and its race (`reflex race`). Nothing has run
> against AWS, Entra or GitHub.

Every race is in [results-v2.0-races.md](results-v2.0-races.md) and `results-v2.0.json`,
written by `reflex race bench --release 2.0` on held-out seeds 111 to 120. The gate is at the end.

## The race, v1.0 to v2.0

The same attackers, seeds and delays as v1.0 (5 minute mean log delay).

| | v1.0 (`react-15m`) | v2.0 (`react-v2`) |
|---|---|---|
| Private route: races where nothing the attacker held still worked at the end | 20/80 | 60/80 |
| Keys and Entra secrets the attacker made, still working at the end | survived | 0 |
| Human-paced `aws-smash` and `github-pat` alerted | 1/20 | 20/20 |
| Benign credentials switched off (held-out corpora, 11,080 credential-days) | 0 | 0 |

`github-pat` is the 20 that still end with something working: the token and its deploy key
are Tier 2, so Reflex only asks.

**Leak routes.** On the public route, the provider's report arrives before most attacker
activity is even logged:

- **AWS:** contained 3 minutes after the attacker's first call (median), against 18 to 22
  minutes on the private route. Exposure fell from 23m30s to 8m30s for `aws-smash` and from
  18m30s to 3m30s for `aws-llmjack` (agentic). Working model calls fell from a median of 21.5 to 6.
- **GitHub:** the alert comes at 3 minutes instead of 7m30s, but revoking a token is an ask.
- **Entra:** no change. Entra sends no exposure report Reflex reads.

## Ahead of the leak

Did `react-v2` switch the key off before the attacker's first call? AWS attackers, agentic,
public route, 20 races a cell:

| Report reaches Reflex in | Push to first call: 45 s | 2 min | 5 min |
|---|---|---|---|
| 1 min (report 10 s after the push) | 0/20 | 10/20 | 20/20 |
| 5 min (report 10 s after the push) | 0/20 | 0/20 | 8/20 |

At the defaults (a 5 minute log delay, first use 2 minutes after the push) it never did. It
depends on how fast the report reaches Reflex, which nobody has measured: CloudTrail averages
about 5 minutes, and AWS Health through EventBridge may be faster (to verify). Against an
attacker who arrives in 45 seconds, nothing that waits for logs gets there first. The other
report delays (1 and 5 minutes after the push) are in the full table.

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

In the race, human-paced `aws-smash` and `github-pat` alert in 20 of 20 races against
`react-v2`; with v1.0 they alerted in 1 of 20. Human-paced `aws-smash` is contained and nothing it
holds still works at the end, in all 10. The GitHub token is an ask: v2.0 doesn't revoke tokens on
its own.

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

## The v2.0 gate (BUILD_PLAN 22.7)

| Gate | Result |
|---|---|
| **Ahead of the leak** | Published at every swept delay (above): 0/20 at the defaults, up to 20/20 with a 1 minute report and a 5 minute attacker. |
| **Lineage** | No AWS key or Entra secret the attacker made survived `react-v2`, on either route or speed (160 races). |
| **Slow burn** | Human-paced attacks alert: `aws-smash` 10/10, `github-pat` 10/10, `aws-llmjack` 10/10, `entra-app` 10/10. |
| **Benign cost** | Held-out corpora: 0 actions on credentials never attacked; 9 asks (v0.3: 9); 95 false alerts (v0.3: 94). The race loop over the v0.2 benign fixtures applied nothing. |
| **Read-only** | The allowlists are unchanged since v1.0.0 (pinned in a test). Lineage's two new actions are Tier 2 asks with no executor. Shrink never applies a policy. |
| **Deterministic, sealed, honest** | Pinned hash on seed 7; the published page is regenerated from the published data in a test; every race is published, losses included. |
| **Secret hygiene** | A secret scanning alert's token is hashed in memory; a test checks no file or output holds it. |
| **Live** | Not measured. There is no lab account. |
