# v0.1 results

Every number has its denominator and says what it was measured on. **Synthetic** means a
fixture built in code from documented response shapes; **live** means the lab in `lab/`.

v0.1.0 shipped on the synthetic column. The live column is planned for v0.1.1
([ADR-0003](adr/0003-ship-v0.1-on-synthetic-fixtures.md)).

## AWS

| Gate (BUILD_PLAN 13) | Target | Synthetic: `fixtures/burst-aws` | Live lab |
|---|---|---|---|
| Trace recall (management events) | 100% | **31/31 (100%)** | not measured yet |
| Children recall | 100% | **3/3 (100%)**: access key, role session, user | not measured yet |
| Responder contamination | 0 | **0** | not measured yet |
| Secret hygiene | 0 | **0** (tests: argv refusal, redaction, no secret in case, ledger or fixture) | not measured yet |
| Read-only | all writes blocked | **5 write calls blocked before the network** in tests; HTTP writes blocked for Entra and GitHub | CloudTrail check for `ReflexReadOnly` write events: not measured yet |
| Time to report | < 5 min | about 2 s for a replay (3 runs: 2.14, 1.88, 2.45 s) | not measured yet |
| Coverage honesty | gaps shown | **yes**: windows over 90 days and failed regions show as gaps (tests) | not measured yet |

How to reproduce the synthetic column:

```
uv run reflex replay fixtures/burst-aws --out cases
uv run pytest tests/test_aws_trace.py tests/test_fixtures.py
```

The live column needs the AWS lab (`lab/README.md`). Replay time isn't the live target: a live
run adds API latency and LookupEvents' 2-requests-per-second limit per region.

## Entra ID

| Gate | Target | Synthetic: `fixtures/burst-entra` | Live lab |
|---|---|---|---|
| Trace recall | 100% | **6/6 (100%)** (sign-ins, directory audits, Activity Log) | not measured yet (needs a P1/P2 test tenant) |
| Children recall | 100% | **1/1 (100%)**: new client secret | not measured yet |
| Responder contamination | 0 | **0** | not measured yet |
| Secret hygiene | 0 | **0**: the secret appears in no case file, report, ledger or fixture (test) | not measured yet |
| Coverage honesty | gaps shown | **yes**: 30-day log retention in a 90-day window is reported as a gap; a missing P1/P2 licence is reported as unavailable | not measured yet |

## GitHub

Synthetic only: the audit log API needs GitHub Enterprise Cloud.

| Gate | Target | Synthetic: `fixtures/burst-github` | Live lab |
|---|---|---|---|
| Trace recall | 100% | **4/4 (100%)** | not measured yet (needs Enterprise Cloud) |
| Children recall | 100% | **2/2 (100%)**: webhook, deploy key | not measured yet |
| Responder contamination | 0 | **0**: Reflex's own audit-log event is separated | not measured yet |
| Secret hygiene | 0 | **0**: the token appears in no output; next moves pipe it from a file | not measured yet |
| Coverage honesty | gaps shown | **yes**: Git events always shown as a gap; no Enterprise Cloud means Trace Unknown | not measured yet |
