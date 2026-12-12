# ADR-0004: Reversible containment by construction

- **Status:** Accepted
- **Date:** 2026-12-12
- **Supersedes:** the "until v0.4" part of [ADR-0001](0001-read-only-by-construction.md).
  Everything else in ADR-0001 still holds.

## Context

v0.4 React lets Reflex switch off a credential on its own (BUILD_PLAN 19). v0.3 measured the
policy in shadow mode first: 0 wrong containments on held-out synthetic data. A responder that
can write is still a different tool. A bug, a bad policy or a wrong alert could lock out
production in the middle of an incident.

There is no sandbox account yet, so v0.4 is built and tested against stubbed APIs only.

## Decision

Containment is a second, separate path, held to these rules:

1. **Separate allowlist.** `safety.py` keeps the read-only allowlist unchanged. It adds
   `WRITE_AWS_OPS` and one Graph pattern (`PATCH /v1.0/servicePrincipals/{id}` setting only
   `accountEnabled`). These hold the Tier 1 actions and their undo calls, and nothing else. AWS
   inline policy writes are allowed only for Reflex's own policy names. The checks run in
   botocore `before-parameter-build` and `before-call` hooks, and before any HTTP request.
2. **Separate code and identity.** Only `src/reflex_responder/react/` builds a
   containment-capable client (tested). It runs as `ReflexContain`, never as `ReflexReadOnly`.
3. **Reversible only.** Tier 1 actions only. Each records the target's state before and after,
   and `reflex actions undo` restores the before-state and checks that it took. Tier 2 actions
   are never carried out by Reflex.
4. **Guards at the moment of acting**, every time, in this order:
   - the kill switch;
   - `--execute`;
   - `mode: react`;
   - a target read from the alert, never guessed;
   - Tier 1;
   - the policy's `scope`;
   - the never-list, which must cover Reflex's own roles;
   - caps.
5. **Human window.** Every action waits out the ratify window in wall-clock time. It can be
   vetoed, or approved early.
6. **Ledger.** Every queue event, read and write is written to a hash-chained ledger.
7. **No live use until a lab exists.** Tests and CI never touch a real account. The release
   notes say v0.4 has not run against a real account until a lab proves it.

## Consequences

- The read-only promise now has one documented exception, and it is narrow enough to test
  exhaustively.
- GitHub gets no automatic action, because none of its token actions can be undone.
- Without a lab, details such as IAM propagation delay and Graph error shapes are known from
  docs only. Each executor keeps a `TODO(verify)` until a lab run checks it.
