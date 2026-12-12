# v0.4 results: React

> **Fake accounts only.** Every number here comes from the gate in
> `tests/test_react_gate.py`. It runs against an in-memory fake AWS account and a fake Entra
> tenant. **Reflex has not carried out any action against a real account.** Live results wait
> for a lab ([ADR-0004](adr/0004-reversible-containment-by-construction.md)).

The gate runs each v0.2 attack fixture end to end, the way a scheduled deployment would:
1. Sense the attack.
2. Decide with the example react policy (`src/reflex_responder/react/example.yaml`).
3. Queue the decision at its log time.
4. Carry it out when it is due, through the real guards, executors and allowlist checks.

It also runs one extra scenario, the Entra fixture's sign-ins from a decoy app (`entra_app_ids`
in `honey.yaml`).

## Gate (BUILD_PLAN 19.7)

| Gate | Target | Result |
|---|---|---|
| Contain | Each AWS and Entra attack ends with its Tier 1 action applied; GitHub ends in `would_ask` with a printed command | **Pass**, with one exception below: the Entra secret burst only asks |
| Time to contain | Reported per attack, with the window and with `approve` | **Reported** (below) |
| No harm on benign data | 0 applied actions on the benign fixtures and held-out seeds 111 to 120 | **Pass**: 0 on the fixtures; 0 wrong containments on seeds 111 to 120, inherited from the default pack (see below) |
| Undo | Every applied action undone; the fake account equals its state before | **Pass** for all 7 scenarios |
| Guards | Scope, never-list, caps, kill switch, veto and dry run proven in tests | **Pass** (`tests/test_react_rails.py`) |
| Writes only on the list | Every call the fakes received is on the allowlist | **Pass**: the fakes check every call with the same function the live guard uses |
| Secret hygiene | No secret in the ledger, queue, logs or reports | **Pass** |
| Live | Not measured until a lab exists | **Not measured** |

## What each attack ended in

| Attack | Ended in |
|---|---|
| aws-burst | `aws.deactivate_access_key` applied |
| honey | `aws.deactivate_access_key` applied |
| session-theft | `aws.revoke_role_sessions` applied |
| llmjacking | `aws.deactivate_access_key` applied |
| entra-decoy | `entra.disable_service_principal` applied, a second alert's copy `noop`; `entra.remove_client_secret` asked |
| entra-secret | `entra.remove_client_secret` asked, with the `az` command printed |
| github-leak | `github.revoke_token` asked, with the `curl` command printed |

**The Entra secret burst is not contained automatically.** It is caught by `RFX-S-006`, an app
signing in from a new network. That detector is always `medium`. On held-out data, 9 benign apps
raised it after a new egress address (docs/results-v0.3.md). Switching off the service
principal on it would have meant 9 wrong containments. So it asks a human, who gets the exact
command. The same sign-ins from a decoy app are contained, because any use of a decoy is an
incident.

## Time to contain (log time)

Measured from the first attacker event (as defined in `tests/test_sense_gate.py`) to the moment
the action was applied. The ratify window is 15 minutes. "Approved at once" is a human running
`reflex approve` the moment the action is queued, so it is a lower bound. Every fixture is
detected on its first attacker event, so the window is the whole wait.

| Attack | Action | With the ratify window | Approved at once |
|---|---|---|---|
| aws-burst | `aws.deactivate_access_key` | 900 s | 0 s |
| entra-decoy | `entra.disable_service_principal` | 900 s | 0 s |
| honey | `aws.deactivate_access_key` | 900 s | 0 s |
| llmjacking | `aws.deactivate_access_key` | 900 s | 0 s |
| session-theft | `aws.revoke_role_sessions` | 900 s | 0 s |

In a real deployment, add the time until the next scheduled `reflex react --apply-due` run,
plus IAM or Graph propagation. A lab has to measure both.

## No harm on benign data

- **Benign fixtures:** Sense and the example policy queue nothing.
- **Held-out seeds 111 to 120:** the example react policy has exactly the default pack's rules,
  networks, suppressions, caps and window (tested). The v0.3 gate shows that pack makes **0**
  wrong containments on those seeds (`tests/test_shadow_gate.py`). React adds guards (scope,
  never-list, kill switch, `--execute`). It never adds a decision, so it can't apply more than
  shadow mode would have.

## Honesty notes

- The fakes model the documented behaviour of IAM and Graph. They don't model propagation
  delay, throttling or eventual consistency. A real read straight after a write may still show
  the old state, and Reflex would then record `failed` where the change did land. TODO(verify):
  measure in a lab, and add a short re-read if needed.
- The revoke policy's 30-second lead time is an estimate. `TODO(verify)` in
  `src/reflex_responder/react/aws.py`.
- Time to contain is in log time. It assumes Reflex runs as each event arrives. It is run on
  exported logs, so the real figure adds the export delay.
