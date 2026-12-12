# Shadow mode

`reflex shadow` runs Sense, applies a [policy](policies.md), and writes what Reflex **would**
have done. **Nothing is done.** No code that could carry out an action exists before v0.4, and
a test checks that nothing in `src/reflex_responder/shadow/` imports a cloud client.

```bash
reflex shadow logs/*.json --policy reflex.yaml --honey honey.yaml --leaks gitleaks.json --out shadow
```

With no `--policy`, Reflex uses its default pack (`reflex policy check` prints what it holds).
`--window`, `--since` and `--baseline` work as they do for `reflex sense`. The command writes
Sense's files (`baseline.json`, `signals.jsonl`, `alerts.jsonl`, `alerts.md`) and two more:

- `decisions.jsonl`: one decision per line.
- `shadow.md`: the same decisions, for people.

It exits 0, because shadow measures and doesn't alert. Use `reflex sense` for exit code 5.

## A decision

| Field | Meaning |
|---|---|
| `id` | `RFX-D-` and 10 hex characters, stable for the same alert and action |
| `policy`, `alert`, `action`, `tier` | Which rule matched which alert, and the action it names |
| `credential`, `principal`, `source` | What the action would hit |
| `outcome` | `would_act`, `would_ask`, `blocked_by_never_list`, `capped` or `suppressed` |
| `detectors` | The alert's detectors that the rule names |
| `first_event` | The earliest event behind the alert |
| `fires_at` | Log time of the first signal the rule matched |
| `lands_at` | `would_act` only: `fires_at` plus the ratify window, when v0.4 would act if no human vetoed it |
| `guard` | Which guard stopped it, and why |
| `blast_radius` | What the action would break; see below |

### Outcomes and guard order

For each alert, every rule is tried in file order. The first rule naming each action wins. The
candidates then go through the guards in log-time order:

1. **Suppressed.** The alert's signals were silenced by a `suppress` entry. The alert isn't
   raised, but the decision it would have led to is kept on record.
2. **Blocked by the never-list.** The credential, or a principal pattern, is on `never`.
3. **Would ask.** A tier 2 action can't be undone, so a human decides. Every GitHub decision
   ends here.
4. **Capped.** Reflex already wanted to act `caps.per_hour` times in the hour before, or
   `caps.per_day` times in the day before.
5. **Would act.** Everything else.

Each credential gets one final decision per action (`would_act`, `would_ask` or
`blocked_by_never_list`): once a key is off, a later alert on it adds nothing. A capped or
suppressed credential can still get a decision later.

### Blast radius

Worked out from the baseline: what Sense learned **before** the examined window.

- `days_used`: days with activity in the 30 days before `fires_at`.
- `services` the credential used, and `last_benign_use`.
- `looks_like`, with `basis`. This is a hint, not proof:
  - `workload` for an Entra app.
  - `person` when a learned user agent looks like a laptop or browser (`Windows/`, `Darwin/`,
    `Mozilla/`, …).
  - `machine` when no learned agent does.
  - `unknown` when nothing was learned, as for a session that started in the window.
- `breaks`: what the action breaks, from the [action catalog](policies.md#actions).

A short-lived session has nothing learned about it, so its blast radius is "unknown". The action
for sessions (`aws.revoke_role_sessions`) cuts every live session of the role, not just this one.

## On a corpus

`reflex corpus score DIR --policy reflex.yaml` runs the engine on every scored day, with one
guard ledger for the whole month. Each decision inherits its alert's verdict (attack, benign or
set aside). The report adds:

- outcomes by verdict;
- every **wrong containment**: a `would_act` on a benign credential (the v0.3 gate allows none);
- **time to contain** for each attack: from the attacker's first event to `would_act`, with and
  without the ratify window.

An attack on a credential that was already switched off shows as `earlier would_act`. That is
usually a wrong containment of the owner's own use, which is counted separately.
