# Findings

Every finding has a stable ID. Severity orders the report; the evidence for each is in the
case's `case.json` and timeline.

| ID | Severity | Fires when | What to do |
|---|---|---|---|
| `RFX-E-001` | high | The credential still works (status active) | Contain it first: the report's first next move is reversible |
| `RFX-E-002` | critical | It was used after the leak time from a network never seen before the leak | Treat as confirmed abuse; trace the new network |
| `RFX-E-003` | critical | It created a child: another key, a session, an identity, a grant, a webhook, a deploy key | Contain every child too; they outlive the parent |
| `RFX-E-004` | high | It can reach a Tier-0 permission (catalogs in `src/reflex_responder/catalogs/`) | Assume the blast radius is that permission |
| `RFX-E-005` | high | A burst: at least 10 calls from one network seconds apart, at least 5 denied, across at least 3 services | The machine-speed pattern of agentic attack tools |
| `RFX-E-006` | medium | Long-lived: no expiry and older than 90 days | Replace with a short-lived credential |
| `RFX-C-001` | info | A log source is missing, or covers less than the window | Activity there is **unknown**, not absent |
| `RFX-R-007` | warn (doctor) | Reflex's own identity can write | Give Reflex only the read-only permissions in `permissions.md` |

## Grades

- **Confirmed:** the provider evaluated it (AWS `SimulatePrincipalPolicy`, an Entra role
  assignment, a classic token's scopes, an audit event).
- **Possible:** allowed only on specific resources, or under conditions, or for one of several
  tokens Reflex can't tell apart, or through ownership of another app. Reflex never upgrades a
  Possible to Confirmed by guessing.
