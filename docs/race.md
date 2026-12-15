# The Race (v1.0)

An emulated agentic attacker races Reflex from the moment a credential leaks. The race is a
**simulation**: nothing leaves your machine, and no cloud account is touched.

- The attacker acts against an in-memory world. Each call becomes a log record in the formats
  Sense reads (CloudTrail, Entra sign-ins, the GitHub audit log).
- Each record reaches Reflex after a delivery delay.
- Every poll interval, Reflex runs its real pipeline on what has arrived: Sense's detectors,
  the example react policy, Shadow's decisions, React's queue, guards and executors.
- Containment changes the same world through the containment allowlist, after a propagation
  delay.

BUILD_PLAN section 21 is the plan. Results are in [results-v1.0.md](results-v1.0.md) once the
benchmark has run.

## Run one race

```bash
uv run reflex race run --attacker minimal --speed agentic --contender react-15m --seed 7
```

It writes `race/race.json`, with every attacker call, when its record was delivered, and every
alert, decision and action Reflex took, on one clock.

| Option | Default | What it is |
|---|---|---|
| `--contender` | `react-15m` | `unopposed`, `shadow`, `react-15m`, `react-5m` or `react-oncall` |
| `--log-delay` | `5m` | Mean delivery delay for every log source |
| `--propagation` | `30s` | How long containment takes to take effect |
| `--poll` | `1m` | How often Reflex reads new logs |
| `--oncall` | `30m` | `react-oncall` only: how long a person takes to answer an alert |
| `--duration` | `6h` | How long the race lasts after the leak |

## Assumptions

| Delay | Default | Source |
|---|---|---|
| CloudTrail delivery | mean 5 min, 1–15 min | AWS: "CloudTrail typically delivers logs within an average of about 5 minutes of an API call. This time is not guaranteed." |
| Entra sign-in delivery | the same | An assumption: no figure found (TODO(verify)) |
| GitHub audit log delivery | the same | An assumption: GitHub documents none (TODO(verify)) |
| Containment takes effect | 30 s | An assumption: IAM says changes take time and gives no figure (TODO(verify)) |

World rules:
- A key works while it is `Active` and its user has no Reflex deny policy.
  `sts:GetCallerIdentity` answers even under an explicit deny, as the STS API reference says.
- A role session keeps working after the key that made it is switched off. Only the role's
  revoke policy ends it. TODO(verify).

## Scoring

t0 is the attacker's first call. A race records:
- the times to alert, to containment, and to dark (no attacker credential works);
- the furthest stage the attacker reached (recon, persistence, escalation, objective);
- any attacker credential still working when the race ends.

**Reflex wins** when the attacker never reaches its objective and nothing survives.
Otherwise the result says why the attacker won.
