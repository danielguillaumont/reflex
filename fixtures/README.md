# Fixtures

Recorded or synthetic API responses that `reflex replay` runs offline.

| Fixture | Provider | Kind | What it shows |
|---|---|---|---|
| `burst-aws` | AWS | **synthetic** | The Burst: 27 calls in 23 seconds after a leak, a new access key, an assumed role, a user created by the new key |
| `burst-github` | GitHub | **synthetic** | A leaked classic PAT downloads two repos, adds a webhook and a deploy key; Reflex's own probe stays out of the suspect timeline |
| `burst-entra` | Entra ID | **synthetic** | A leaked client secret signs in from a new network, fails to grant itself a role, and adds a new secret to its own app |
| `outbreak/example` | GitHub Actions | **synthetic** | v5.0: a fake org hit by a poisoned action and package. Workflows, runs, a secret inventory, trust policies, a lockfile, and `ground_truth.json` of what `reflex outbreak scope` must and must not find |

Each folder holds:

- `meta.json`: the case ID, the clock, the leak time, the credential (never a secret).
- `responses.json`: every API call Reflex makes, with its response or error.
- `ground_truth.jsonl`: what the attacker (emulator) did, one action per line.

Run one:

```
uv run reflex replay fixtures/burst-aws --out cases
```

It writes the case and prints the release gate (trace recall, children recall, responder
contamination, coverage honesty) against the ground truth.

**Synthetic** means built by code in `tests/` from documented response shapes, not recorded
from a real account. All values are fake: account `111111111111`, documentation IP ranges, key
IDs ending in `EXAMPLE`. Regenerate with `uv run python scripts/make_fixtures.py`; a test
fails if the committed copy drifts from its builder.

A **recorded** fixture comes from the lab (`lab/`): `reflex explain --record DIR`, then
`reflex sanitize DIR` (accounts become `111111111111`, IPs become documentation addresses,
and anything that still looks like a secret blocks the fixture).
