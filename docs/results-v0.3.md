# v0.3 results

The **before** column below is v0.2.0's detectors, unchanged, measured on synthetic
organisations from `reflex corpus generate` (generator version 1). The **after** column comes
in H4, once the policy language and CIDR networks exist. Both are scored on the held-out seeds
101 to 110 (BUILD_PLAN 18.6).

**Honesty notes:**
- The generator's credential types were written and frozen in H1, before any tuning.
- Seed 101 was used to debug the scorer while the generator was built. Only the scoring rules
  changed after that: leaked credentials now count as compromised from the leak time, and labels
  are rounded to whole seconds. No credential type changed.
- Everything here is synthetic. Real-world false-positive rates will differ.

## Before tuning (v0.2.0 detectors, held-out seeds 101 to 110)

Ten 30-day organisations: 281,762 events examined over **10,333 benign credential-days** (8,856
without CI sessions, which live for minutes). The first 7 days of each are only learned.

| | False alerts | Per 100 credential-days | Without CI sessions |
|---|---|---|---|
| **All** | **458** | **4.43** | **5.17** |
| `RFX-S-003` burst from a new place | 435 | 4.21 | 4.91 |
| `RFX-S-005` AI model use | 10 | 0.10 | 0.11 |
| `RFX-S-006` app from a new network | 13 | 0.13 | 0.15 |
| `RFX-S-001`, `-002`, `-004` | 0 | 0.00 | 0.00 |

**Gate target: at most 1 per 100.** Before tuning, Sense is about 4.4 times over it.

| Credential type | Credential-days | False alerts | Per 100 | Cause |
|---|---|---|---|---|
| CI key on hosted runners | 287 | 377 | **131.36** | every run comes from a different runner address |
| SaaS integration | 1,232 | 34 | 2.76 | a vendor moving to a new egress range |
| Person new to Bedrock | 166 | 10 | 6.02 | a team's first, legitimate Bedrock use |
| Person | 1,837 | 14 | 0.76 | a script run from home or a hotel never seen before |
| Entra app | 1,337 | 13 | 0.97 | a new egress address added |
| Nightly or weekly job | 905 | 10 | 1.10 | a job moved to a new host |
| CI key on its own runner, CI session, Bedrock app, GitHub bot, GitHub person | 4,569 | 0 | 0.00 | |

179 alerts on compromised credentials after their attack were set aside, not scored.

### Attacks

| Attack | Expected | Raised the expected detectors | Raised any alert |
|---|---|---|---|
| Leaked AWS key, machine-speed agent | `RFX-S-002`, `RFX-S-003` | **10/10** | 10/10 |
| Decoy key tried | `RFX-S-001` | **10/10** | 10/10 |
| Leaked GitHub token | `RFX-S-002` | **10/10** | 10/10 |
| CI session replayed elsewhere | `RFX-S-004` | **10/10** | 10/10 |
| LLMjacking at human speed | `RFX-S-005` | **10/10** | 10/10 |
| Leaked Entra app secret | `RFX-S-006` | **10/10** | 10/10 |
| *Variant:* slow attacker, under the burst rule | none | | **0/10** |
| *Variant:* attacker inside the CI runner range, with CI's user agent | none | | 8/10 |

**When each attack was detected** (log time, measured from the attacker's first event):
- **Decoy, session theft and Entra secret:** at the first attacker event.
- **LLMjacking:** at the first Bedrock call, 8 to 19 s after the attacker's first event, which
  is `GetCallerIdentity`.
- **Leaks:** at the attacker's first call in 8 of 20. In the other 12, the leak was flagged on
  the owner's own use after the leak, before the attacker arrived.

The 8 inside-range catches are luck: each runner address happened to be new to that key.
Treating the runner range as known, which H2 adds to cut the CI false alerts, will lose them
unless something else gives the attacker away.

## Reproduce

```bash
for s in $(seq 101 110); do uv run reflex corpus generate --seed $s --out corpus/seed-$s; done
uv run reflex corpus score corpus/seed-* --out corpus/before.md
```

`corpus/` is git-ignored: each corpus is about 20 MB and holds fake GitHub tokens in its leak
report. Generating ten takes about 20 s; scoring them takes about a minute.
