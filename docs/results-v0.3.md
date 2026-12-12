# v0.3 results

Reflex v0.3 runs its response rules in shadow mode on synthetic organisations from
`reflex corpus generate` (generator version 1) and counts how often they would have hit the wrong
credential. Every number below comes from **held-out seeds 111 to 120** and the **default policy
pack** (`src/reflex_responder/shadow/default.yaml`), unless it says otherwise.
`tests/test_shadow_gate.py` checks it in CI.

## The gate (BUILD_PLAN 18.8)

| Gate | Target | Held-out seeds 111 to 120 | |
|---|---|---|---|
| Recall | every v0.2-style attack raises its alert | **60/60** | pass |
| Wrong containment | 0 `would_act` on benign credentials | **0** in 11,080 benign credential-days | pass |
| Alert false positives | at most 1 per 100 benign credential-days | **0.85** (94 alerts) | pass |
| Explained | every false positive has a cause, fixed or accepted | 6 causes, all listed below | pass |
| Time to contain | reported for each attack | see "Attacks" | reported |
| Guards | never-list, caps and expired suppressions proven | `tests/test_shadow.py`, `tests/test_policy.py` | pass |
| Still read-only | no cloud calls from `sense`, `shadow` or `corpus` | import checks in the tests | pass |
| Secret hygiene | unchanged from v0.2 | v0.2 gate tests, plus decision files | pass |

New attack variants have no target. 6 of 20 raised an alert; see "Attacks".

## Honesty notes

- The credential types were written and frozen in H1, before any tuning. They didn't change.
- **Tuning seeds:** 1 to 5, and then 101 to 110 as well. The first round of tuning used seeds 1
  to 5 only. After that, scoring the then-held-out seeds 101 to 110 found one wrong containment
  (a person new to Bedrock, seed 103), and the AI-spend rule was changed to fix it. Under
  BUILD_PLAN 18.6, that makes 101 to 110 tuning data, so **seeds 111 to 120 became the held-out
  set**. Nothing was changed after looking at them.
- Seed 101 was also used to debug the scorer while the generator was built (see H1 below).
- The "before" column on seeds 111 to 120 is v0.3 at the H3 merge (commit `1015890`). Its
  detectors are v0.2.0's, and its policy is the untuned default pack.
- Everything is synthetic, and the attacks are ones this project wrote. Real-world rates will
  differ. In particular, real hosted runners spread over far more addresses than the corpus
  pool, so in real life, add your runner ranges to `networks` (`docs/policies.md`).

## What was tuned

Three changes, each made for a cause seen on the tuning seeds:

1. **Roaming credentials** (`RFX-S-003`, `ROAMER_NETWORKS = 5`). A credential already seen on
   5 or more networks roams: a hosted runner pool, or a person on the move. A new network alone
   is no novelty for it. A new user agent, a new service or recon still is. This fixed
   **CI keys on hosted runners**: 131 false alerts per 100 credential-days before, 0 after.
2. **Burst severity** (`RFX-S-003`). A burst from a new place is `high` only when it also does
   something new: a service the credential never used, or at least 3 and a quarter of its calls
   denied. Otherwise it is `medium`. The default pack only acts on `high` bursts, so a job moved
   to a new host still raises an alert, but Reflex wouldn't switch its key off.
3. **AI-spend severity** (`RFX-S-005`). First-time Bedrock use is `high` only with a sign of
   abuse described in LLMjacking research, or from both a new network and a new user agent
   family (versions ignored, so an AWS CLI upgrade isn't a new tool). The signs of abuse are
   checking prompt logging, turning on model access, and failed invocations. Otherwise it is
   `medium`, and the default pack doesn't act on it.

Results on the tuning seeds 1 to 5 and 101 to 110 after all three changes: 0.81 false alerts
per 100 credential-days, 0 wrong containments, 90/90 v0.2-style attacks.

## Before and after (held-out seeds 111 to 120)

Ten 30-day organisations, **11,080 benign credential-days** (9,060 without CI sessions). The
first 7 days of each are learned only.

| | Before | After |
|---|---|---|
| False alerts | 547 | **94** |
| Per 100 benign credential-days | 4.94 | **0.85** |
| Per 100, without CI sessions | 6.04 | 1.04 |
| `would_act` on benign credentials | 71 | **0** |
| `would_ask` on benign credentials | 9 | 9 |
| v0.2-style attacks raising every expected detector | 60/60 | **60/60** |
| v0.2-style attacks reaching `would_act` | 39/60 | 40/60 |

The other 20 attacks end in `would_ask`: the GitHub and Entra attacks, whose only actions can't
be undone. Before tuning, one attack only reached an "earlier would_act": a benign burst had
already switched off its key.

### False alerts by detector (after)

| Detector | False alerts | Per 100 credential-days |
|---|---|---|
| `RFX-S-003` burst from a new place | 75 | 0.68 |
| `RFX-S-005` AI model use | 10 | 0.09 |
| `RFX-S-006` app from a new network | 9 | 0.08 |
| `RFX-S-001`, `-002`, `-004` | 0 | 0.00 |

### Every cause of a false alert (after)

Each false alert on seeds 111 to 120 has one of these causes. Each cause is fixed or accepted.

| Detector | Credential type | Alerts | Per 100 | Cause | Status |
|---|---|---|---|---|---|
| `RFX-S-003` | saas | 46 | 4.10 of 1,121 | a vendor moving to a new egress range | accepted: `medium`, never contained; list the vendor's ranges in `networks` |
| `RFX-S-003` | person | 18 | 0.98 of 1,845 | a script run from home or a hotel never seen before | accepted: `medium`, never contained |
| `RFX-S-003` | job | 10 | 1.10 of 909 | a job moved to a new host | accepted: `medium`, never contained |
| `RFX-S-003` | person-new-to-bedrock | 1 | 0.60 of 167 | a fast run from a new place | accepted: `medium`, never contained |
| `RFX-S-005` | person-new-to-bedrock | 10 | 5.99 of 167 | a team's first, legitimate Bedrock use | accepted: `medium`, never contained; worth a look, or suppress with an expiry |
| `RFX-S-006` | entra-app | 9 | 0.52 of 1,718 | an app given a new egress address | accepted: ends in `would_ask`; list the egress in `networks` |
| `RFX-S-003` | ci-key-hosted | 0 | 0.00 of 337 | every run from a different runner address | fixed: roaming credentials |

## Attacks (held-out seeds 111 to 120)

Times are in log time, from the attacker's first event, as minimum / median / maximum. "Lands"
adds the 15-minute ratify window, the time a human would have to veto in v0.4.

| Attack | Raised the expected detectors | Outcome | Detect | Would act | Lands |
|---|---|---|---|---|---|
| Leaked AWS key, machine-speed agent | **10/10** | would_act 10 | −45.6 h / −4.3 h / 0 s | same | +15 min |
| Decoy key tried | **10/10** | would_act 10 | 0 s | 0 s | 15 min |
| Leaked GitHub token | **10/10** | would_ask 10 | −25.2 h / 0 s / 1 s | a human decides | |
| CI session replayed elsewhere | **10/10** | would_act 10 | 0 s | 0 s | 15 min |
| LLMjacking at human speed | **10/10** | would_act 10 | 9 / 16 / 20 s | 9 / 16 / 20 s | 15 min 9 s to 15 min 20 s |
| Leaked Entra app secret | **10/10** | would_ask 10 | 0 s | a human decides | |
| *Variant:* slow attacker, under the burst rule | no target | none | missed 10/10 | | |
| *Variant:* attacker inside the CI runner range, with CI's user agent | no target | would_act 6 | 3 / 4 / 4 s, 6 of 10 | same | 15 min 3 s to 15 min 4 s |

A negative time means Reflex flagged a leaked credential on its owner's own use after the leak,
before the attacker arrived. With a leak report as input, the key would be off before it was
abused.

**What is missed, and why:**
- **The slow attacker** stays under the burst rule and doesn't touch Bedrock. Nothing in v0.3
  catches it without a leak report or a decoy.
- **The attacker inside the runner range** is caught 6 times in 10, because its recon calls
  services the key never used or gets denied. The other 4 look like CI doing its job.

## Before tuning on seeds 101 to 110 (H1, kept for the record)

This table was measured in H1, when 101 to 110 were the held-out seeds, with v0.2.0's detectors
and no policy: 281,762 events over 10,333 benign credential-days. **458 false alerts, 4.43 per
100 credential-days.** By detector: `RFX-S-003` 435, `RFX-S-005` 10, `RFX-S-006` 13. CI keys on
hosted runners alone had 377 false alerts in 287 credential-days. Every v0.2-style attack (60/60)
raised its expected detectors. The slow attacker was caught 0/10, and the inside-range attacker
8/10, by luck (each runner address was new to that key).

## Reproduce

```bash
for s in $(seq 111 120); do uv run reflex corpus generate --seed $s --out corpus/seed-$s; done
uv run reflex corpus score corpus/seed-* --policy src/reflex_responder/shadow/default.yaml \
  --out corpus/after.md
```

`corpus/` is git-ignored: each corpus is about 20 MB and holds fake GitHub tokens in its leak
report. Generating ten takes about 20 s; scoring them takes about 40 s.
