# ADR-0001: Read-only by construction

- **Status:** Accepted
- **Date:** 2026-12-11

## Context

Reflex runs during incidents, under pressure, with a responder identity that can read sensitive
logs and identity data across cloud accounts. v0.1 (Explain) only needs to read. Containment
(v0.4) will need writes, but only once Explain is trusted and the guardrails in BUILD_PLAN.md
exist.

A promise of "we only call read APIs" in code review is not enough. One wrong boto3 call or one
`POST` in a helper would turn an investigation tool into something that changes production in
the middle of an incident.

## Decision

Until v0.4, Reflex is read-only **by construction**, not by convention:

1. **AWS:** a botocore `before-call` event hook rejects any operation not in
   `ALLOWED_AWS_OPS` before the request is signed or sent.
2. **Microsoft Graph, Azure Resource Manager, GitHub:** all HTTP goes through one shared
   `httpx` client that allows `GET`, plus `POST` only to the Azure Resource Graph query endpoint
   and to Graph `$batch` with GET-only inner requests.
3. **Self-audit:** `reflex doctor` reports any write permission the responder identity holds
   (finding RFX-R-007).
4. **Leaked secrets are not used by default.** Calls authenticated with the leaked credential
   itself happen only with `--probe`, and each one is recorded in the case ledger.

Each rule has a unit test that tries to break it and asserts the request never reaches the
network.

## Consequences

- Some useful checks are impossible in v0.1, such as testing whether a key still works by
  using it. `--probe` covers the cases where that's needed, explicitly.
- v0.4 will introduce a second, separate allowlist for containment operations, each one
  reversible, behind the policy and ratification rules. That change needs its own ADR.
