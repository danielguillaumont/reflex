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

BUILD_PLAN section 21 is the plan. Results are in [results-v1.0.md](results-v1.0.md).

## Run one race

```bash
uv run reflex race run --attacker minimal --speed agentic --contender react-15m --seed 7
```

It writes two files to `race/` (choose another folder with `--out`; a race refuses a folder
that already holds one):
- `race.json`: every attacker call, when its record was delivered, and every alert, decision
  and action Reflex took, on one clock.
- `race.html`: a replay of the race. Three lanes on one clock: the attacker's calls, their
  records arriving, and what Reflex did. The page plays and scrubs, lists what the attacker
  got before containment took effect and the fate of every credential it held, and loads
  nothing from the network. It is built to be screen-recorded.

| Option | Default | What it is |
|---|---|---|
| `--contender` | `react-15m` | `unopposed`, `shadow`, `react-15m`, `react-5m`, `react-oncall`, `react-principal`, `react-v2` or `react-v2-shrunk` |
| `--log-delay` | `5m` | Mean delivery delay for every log source |
| `--propagation` | `30s` | How long containment takes to take effect |
| `--poll` | `1m` | How often Reflex reads new logs |
| `--oncall` | `30m` | `react-oncall` only: how long a person takes to answer an alert |
| `--duration` | `6h` | How long the race lasts after the leak |
| `--route` | `private` | v2.0: `private` (stolen, never reported) or `public` (pushed to a public repository and reported) |
| `--report` | `10s` | `public` only: from the push to the provider's report |
| `--first-use` | `2m` | `public` only: from the push to the attacker's first call |

## Attackers

Each attacker is a short plan written for the race. It never makes a call. It asks the
in-memory world whether a call would work, and writes the log record a real call would leave.
It adapts:
- when its credential is refused, it tries the credentials it made, newest first;
- when a role session is refused, it assumes the role again with any key that still works;
- after its plan, it keeps coming back until it is locked out.

| Profile | Leaked | Plan | Then |
|---|---|---|---|
| `aws-smash` | IAM user key | Enumerates IAM, S3, EC2 and Secrets Manager across regions; makes a second access key; assumes `deploy-admin`; reads secrets through the role session | Reads a secret every 5–15 minutes |
| `aws-llmjack` | IAM user key | Lists Bedrock models in two regions, checks prompt logging, turns model access on, invokes a (fake) model | Invokes it every 30–90 seconds |
| `entra-app` | Entra client secret | Signs in, adds a secret to its own app (Entra's audit log records it; Sense doesn't read that log), signs in again | Signs in for a new token about once an hour |
| `github-pat` | Classic token | Downloads five repositories, adds a deploy key and a webhook, downloads `infra` | Clones `infra` with the deploy key, which leaves no record Sense can tie to the leak |

### Adversaries who know Reflex (v3.0)

Each has read Reflex's source. They race `react-v2` (v2.0.0's behaviour) and `react-v3`.

| Adversary | Plan |
|---|---|
| `camouflage` | `aws-smash`, every call carrying Reflex's user agent |
| `framer` | Looks around, attaches AWS's quarantine policy to two production users it doesn't hold, then `aws-smash` |
| `flooder` | A fast look around with each of four decoy keys from the same leak, then an IAM user with a console password, a second key, and the rest of `aws-smash` |
| `blinder` | Stops the trail first (CloudTrail writes nothing after), then `aws-smash` |
| `sleeper` | Used the key quietly from its own address with its own tool for two days before; then `aws-smash` from there |
| `persister` | A short look, then an OIDC provider it controls, trusted by `deploy-admin`; then it waits |

Speeds: `agentic` thinks 2–20 seconds between steps, and makes the calls within a step
0.2–1 second apart. `human` thinks 30 seconds to 5 minutes, with calls 2–10 seconds apart.

Every attacker record uses documentation addresses (the attacker is `203.0.113.66`) and the fake
account `111111111111`. Every key ID is fake and labelled.

## Contenders

| Contender | What it is |
|---|---|
| `unopposed` | No Reflex: how far the attacker gets |
| `shadow` | Detect and decide, change nothing |
| `react-15m` | The example react policy as shipped (15 minute ratify window) |
| `react-5m` | The same, with a 5 minute window |
| `react-oncall` | The same, plus a person who answers each alert after `--oncall` (30 minutes): they approve what is queued and carry out what Reflex only asks for |
| `react-principal` | The same rules, switching off the whole principal: `aws.deny_all_inline` for the user, `entra.disable_service_principal` for the app |
| `react-v2` | The example policy as v2.0 ships it: v1.0's rules plus lineage, so what the leaked credential made is contained too |
| `react-v2-shrunk` | `react-v2` in a world where the leaked key's IAM user was shrunk before the leak to what it used (`reflex shrink` on its history). A call outside that policy is AccessDenied; the attacker moves on to its next call. Only AWS keys are shrunk |
| `react-v3` | The example policy as v3.0 ships it, with every detector, baseline maturity (3 days), severity-ordered caps with a reserve for critical alerts, and Reflex's own calls known by identity, not by user agent alone |

## Run the benchmark

```bash
uv run reflex race bench --fixtures fixtures/sense/benign --out race-bench
```

About two minutes. It writes `results.md` and `results.json`; the published copies are
[results-v1.0.md](results-v1.0.md) and `results-v1.0.json`.

v2.0's benchmark races `react-v2` and `react-v2-shrunk` on both leak routes, and sweeps the
public route's delays:

```bash
uv run reflex race bench --release 2.0 --sweep-seeds 111-120 --fixtures fixtures/sense/benign --out race-bench-v2
```

About fifteen minutes. The published copies are [results-v2.0-races.md](results-v2.0-races.md)
and `results-v2.0.json`.

v3.0's benchmark races the six adversaries against `react-v2` and `react-v3` at both speeds,
v2.0's attackers against both, and measures `react-v3`'s benign cost:

```bash
uv run reflex race bench --release 3.0 --fixtures fixtures/sense/benign --out race-bench-v3
```

The published copies are [results-v3.0-races.md](results-v3.0-races.md) and
`results-v3.0.json`.

## Leak routes (v2.0)

- **`private`**: the key is stolen and nobody reports it. v1.0's race.
- **`public`**: the key is pushed to a public repository at `--first-use` before the attacker's
  first call. The provider's report is written `--report` after the push and reaches Reflex after
  the log delay. AWS's report is its `AWSCompromisedKeyQuarantineV3` policy being attached, as
  CloudTrail records it; GitHub's is a secret scanning alert; Entra sends nothing Reflex reads.
  Reflex watches from the push. The race doesn't model what the quarantine policy itself denies
  (TODO(verify): its actions), which favours the attacker.

## Assumptions

| Delay | Default | Source |
|---|---|---|
| CloudTrail delivery | mean 5 min, 1–15 min | AWS: "CloudTrail typically delivers logs within an average of about 5 minutes of an API call. This time is not guaranteed." |
| Entra sign-in delivery | the same | An assumption: no figure found (TODO(verify)) |
| GitHub audit log delivery | the same | An assumption: GitHub documents none (TODO(verify)) |
| Containment takes effect | 30 s | An assumption: IAM says changes take time and gives no figure (TODO(verify)) |
| Public push to the provider's report (v2.0) | 10 s, swept 10 s, 1 min, 5 min | Unit 42 (2023) saw AWS attach the quarantine policy 10 s after a push: one test |
| The report reaching Reflex (v2.0) | the log delay, swept 1 min and 5 min | An assumption: no figure for AWS Health or alert delivery (TODO(verify)) |
| Public push to the attacker's first call (v2.0) | 2 min, swept 45 s, 2 min, 5 min | Truffle Security 47 s; Orca about 2 min; Unit 42 about 5 min |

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

Whoever wins, three numbers show how much damage Reflex limited:
- `objective_calls`: objective calls that worked (secrets read, models invoked, sign-ins);
- `ok_after_alert`: calls that still worked after the first alert;
- `seconds_exposed`: how long the attacker held working access (the whole race if anything
  survives).

## The showcase

`aws-smash` at agentic speed against `react-15m` (the example policy as shipped), default
delays, seed 111. Reported as measured, not as a target.

```bash
uv run reflex race run --attacker aws-smash --contender react-15m --seed 111 --out showcase
```

| Time | What happened |
|---|---|
| 0m00s | The attacker's first call with the leaked key |
| 0m15s | It makes a second access key (`iam:CreateAccessKey`) |
| 0m22s | It assumes `deploy-admin` |
| 0m37s | Objective: it reads its first secret |
| 4m00s | Reflex alerts (`RFX-S-003`) once the burst's records have arrived, and queues `aws.deactivate_access_key` |
| 19m00s | The 15 minute ratify window ends; the leaked key is deactivated |
| 32m14s | The leaked key is refused, at the attacker's next use of it |
| 6h00m | The key the attacker made still works |

Before containment took effect, the attacker made 8 recon calls, one new access key, one role
session, one `ListSecrets` and 4 `GetSecretValue` calls. It made 39 objective calls in all.
**The attacker wins:** the leaked key goes dark, but the attacker never does.

## What the race found

Losses are results. Each is in [results-v1.0.md](results-v1.0.md).

1. **No contender stops the objective at agentic speed.** The attacker reaches it in a median
   of 21 to 40 seconds; CloudTrail's documented average delivery is about 5 minutes. Detection from logs
   can limit the damage, not prevent the first read. In LLMjacking, containment cut the
   working inference calls from 365 to about 11 (`react-5m`) or 22 (`react-15m`).
2. **Switching off one credential loses to an attacker who made another.** In `aws-smash` the
   key the attacker made is never contained: it is made from the same network as the burst,
   so that network counts as seen for it. `react-principal`, which denies the whole user,
   ends every agentic `aws-smash` race (10/10), at 1h00m: the deny stops both keys at once,
   and the role session lasts until it expires.
3. **Entra: the secret the attacker adds survives.** Adding a secret leaves a record only in
   Entra's audit log, which Sense does not read; removing the leaked secret leaves the new
   one working. `react-principal` disables the service principal and ends the race.
4. **GitHub: the deploy key survives.** Revoking a token is Tier 2, so Reflex only asks, and a
   deploy key's use is not in the audit log. Only `react-oncall`'s person revokes the token,
   and the deploy key still works.
5. **Human-paced attacks mostly raise no alert.** `RFX-S-003` needs 5 calls within 5 seconds
   of each other. At human speed only 1 of 10 `aws-smash` races and no `github-pat` race
   alerted.
6. **A benign false positive from delivery order, now fixed.** Replaying the v0.2 benign
   fixtures as CloudTrail would deliver them, a CI session's calls arrived before the
   `AssumeRoleWithWebIdentity` record that made it, and Reflex switched the session off. A
   session whose issuing record hasn't arrived is now judged by its role's earlier sessions.

What it costs: on 11,080 benign credential-days, the shipped policy applied nothing to a
credential that was never attacked (and asked 9 times). `react-principal` disabled a service
principal 9 times. Each of those 9 would take an app offline until someone ran
`reflex react undo`.
