# v0.2 results

Measured on **synthetic** fixtures built in code (`tests/sense_logs.py`, committed under
`fixtures/sense/`). There is no live column yet: see
[ADR-0003](adr/0003-ship-v0.1-on-synthetic-fixtures.md).

| Gate (BUILD_PLAN 17.6) | Target | Synthetic result |
|---|---|---|
| Detection | Each attack raises exactly one alert, for the right credential, with the expected detectors | **6/6** scenarios (table below) |
| False alerts | 0 on the benign corpus | **0** alerts on 711 benign events (18 credentials over 7 to 11 days) |
| Time to detect (log time) | Honey and leak: the first event. Burst: by the 5th call. Session and AI spend: the first offending call | **met in 6/6** |
| Secret hygiene | No scanner secret in any output | **0**: an AWS secret, a GitHub token and an Entra secret in a TruffleHog report appear in no output file, console line or error |
| No cloud calls | None | **none**: no imports of the cloud clients in `sense/` (AST test), and a full run with sockets disabled passes |

## Attack scenarios

| Scenario | Fixture | Alert | Detectors | Detected at |
|---|---|---|---|---|
| Leaked AWS key, machine-speed agent | `burst-aws.cloudtrail.json` and `inputs/leaks.gitleaks.json` | critical | `RFX-S-002`, `RFX-S-003` | first call after the leak; burst at its 5th call |
| Decoy AWS key tried | `honey-aws.cloudtrail.json` and `inputs/honey.yaml` | critical | `RFX-S-001` | first call |
| Leaked GitHub token | `burst-github.audit-log.json` and a gitleaks report built at test time | critical | `RFX-S-002` | first use after the leak |
| CI session replayed elsewhere | `session-ci.cloudtrail.json` | high | `RFX-S-004` | first call from the new IP |
| LLMjacking at human speed | `llmjacking-aws.cloudtrail.json` | high | `RFX-S-005` | first Bedrock call |
| Leaked Entra app secret | `burst-entra.signins.json` | medium | `RFX-S-006` | first sign-in from the new IP |

The GitHub burst has only four audit events, which is too few for the burst rule. Sense finds
it through the leak report, the way a secret scanner would find it in practice.

## Benign corpus (`fixtures/sense/benign/`)

| Credential | Normal pattern | Why it must stay quiet |
|---|---|---|
| CI deploy key | 20 calls a second apart, daily, same network and tool | fast, but from a known place |
| Nightly job | 8 quick calls every night | fast, but from a known place |
| A person | office or home, three regions; travels in the window (new IP, new region, newer CLI) | new places, but at human speed |
| Bedrock app | model calls every day | already uses Bedrock |
| CI OIDC sessions | a new session per run, used from the runner and once through CloudFormation | each session stays on its issuing network |
| Entra app | hourly sign-ins from two egress IPs | known networks |
| Rotated Entra secret | first sign-ins in the window | too little history to judge |
| GitHub release bot | 6 calls in 6 s, daily | fast, but from a known place and agent |

## Reproduce

```
uv run pytest tests/test_sense_gate.py
uv run reflex sense fixtures/sense/*.json fixtures/sense/benign/*.json \
  --honey fixtures/sense/inputs/honey.yaml --leaks fixtures/sense/inputs/leaks.gitleaks.json
```

A full run over all fixtures (807 events) takes about 4.5 s, including `uv` startup.

**Not measured yet:** false alerts on real logs (v0.3 measures this on a larger corpus), and
anything live.
