# The synthetic organisation

`reflex corpus generate --seed N --out DIR` writes a month of fake activity. Every key ends in
`EXAMPLE`, every address comes from 198.51.100.0/24 (the organisation) or 203.0.113.0/24
(attackers), and the account is 111111111111. The same seed always gives the same bytes.

## What's in a folder

| File | What |
|---|---|
| `cloudtrail/YYYY-MM-DD.json` | CloudTrail as delivered to S3: `{"Records": [...]}` |
| `entra-signins.json` | Entra service principal sign-ins in Graph's `{"value": [...]}` shape |
| `github-audit.json` | GitHub audit log as JSON lines |
| `inputs/honey.yaml` | Three decoy keys: one is tried by an attacker, two stay untouched |
| `inputs/leaks.gitleaks.json` | gitleaks findings for the two leak attacks (fake secrets) |
| `labels.jsonl` | Ground truth for each attack: credential, time span, leak time, event IDs, expected detectors |
| `credentials.json` | Every credential, its type, and its `consumers` (generator version 2): what must get a replacement before it can go |
| `corpus.json` | Seed, dates, counts and generator version |

Generator version 2 (v0.5 L2) only adds the `consumers` labels. The log streams and attack
labels are byte-identical to version 1 (a test pins their hash), so v0.3's results still hold.
Short-lived sessions and decoys have no consumers.

## Credential types (generator version 1, frozen in H1)

| Type | Normal behaviour | Innocent but suspicious-looking |
|---|---|---|
| CI key, own runner | 1 to 4 deploys a workday, 10 to 40 calls each, 0.3 to 2 s apart | none |
| CI key, hosted runners | the same pattern from 198.51.100.128/26 | a new runner address every run |
| CI session (OIDC) | a new session per run, used only from its runner; sometimes a call made through CloudFormation | none |
| Person | office, home or VPN; human speed; 1 to 3 regions | travel to a hotel; a CLI upgrade; a script burst on 10% of active days |
| Nightly or weekly job | 5 to 30 calls, 1 to 3 s apart | one job moves to a new host mid-month |
| SaaS integration | 3 to 8 batches a day from 2 or 3 egress addresses | one vendor changes its egress range mid-month |
| Bedrock app | 10 to 60 model calls a day | none |
| Person new to Bedrock | a person who starts using Bedrock mid-month | the first Bedrock use itself |
| Entra app | a sign-in every 1 to 2.5 hours from 2 egress addresses | secret rotation (with stray old-secret failures); one app adds an egress address |
| GitHub bot | a daily run of 4 to 12 fast actions | none |
| GitHub person | human-speed actions from office or home | none |

## Attacks (one of each per corpus, from day 10)

| Kind | What the attacker does |
|---|---|
| `aws-leak-burst` | A key found by gitleaks is used for 20 to 40 fast recon calls, mostly denied |
| `honey` | A decoy key is tried 2 to 5 times |
| `github-leak` | A leaked token is used for 3 to 8 slow actions from a new address |
| `session-theft` | A CI session is replayed from elsewhere 15 to 50 minutes after it was issued |
| `llmjacking` | A key that never used Bedrock checks logging, probes a model, accepts terms, then streams |
| `entra-secret` | An app secret signs in 1 to 4 times from a new address |
| `slow-attacker` (variant) | 15 to 40 recon calls, 30 to 120 s apart, with a common CLI user agent |
| `inside-runner-range` (variant) | Fast recon from the CI runner range using the CI key's own user agent |

## How scoring works

`reflex corpus score DIR…` replays each corpus one day at a time, as a daily scheduled
`reflex sense` would: it learns from every earlier event, then examines that day. The first 7
days are only learned.

- An alert is a **true positive** when it names an attacked credential between the moment the
  credential was compromised and an hour after the attack's last event. For a leak, the moment
  of compromise is the leak time.
- Every other alert is a **false positive**.
- **Denominators** are benign credential-days: pairs of credential and day with at least one
  benign event.
- A compromised credential stops counting from the day it was compromised. Alerts on it after
  that are set aside, not scored.
