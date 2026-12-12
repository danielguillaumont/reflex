# Methodology

How Reflex reaches each answer, and where each answer stops.

## The four questions

| Question | AWS access key | Entra client secret | GitHub token |
|---|---|---|---|
| **Identify:** whose is it? | `sts:GetAccessKeyInfo` → account; `iam:GetAccessKeyLastUsed` → user. The secret is never needed. | The secret's first 3 characters match `passwordCredentials[].hint`. Several matches → Reflex asks for `--app-id` instead of guessing. | `hashed_token` (base64 SHA-256) searched in the org audit log; or `--probe` (`GET /user` with the token, opt-in). |
| **Reach:** what can it do? | `SimulatePrincipalPolicy` over a Tier-0 catalog; policy documents for resource-scoped grants; roles it can assume, one hop. | App roles by name, directory roles and eligibility, Azure RBAC and Key Vault access policies (Resource Graph), owned apps. | Classic scopes, the owner's org role, the org's fine-grained token list. |
| **Trace:** what did it do? | CloudTrail `LookupEvents` by key ID, every enabled region. | Service principal sign-ins, directory audits, Azure Activity Log. | Org audit log by `hashed_token`. |
| **Children:** what did it create? | Keys, sessions, users, roles, policies, key pairs, instances, functions; keys and sessions are traced one hop. | New secrets, role members, owners, consents, role assignments, managed identities, federated credentials. | Deploy and SSH keys, collaborators, members, webhooks, app installations, secrets. |

## The timeline

Every provider's events go through the same steps (`timeline.py`):

1. **Responder split.** Calls carrying Reflex's user agent (`reflex/<version> case/<id>`) go to
   a separate section. They're never counted as suspect.
2. **Leak split.** With `--leaked-at`, each event is before or after the leak.
3. **Novelty.** After the leak, a network or user agent never seen before the leak is marked.
4. **Bursts.** At least 5 calls from one network, each within 5 seconds of the last, form a
   burst.

## Coverage, or "unknown is not empty"

Each source reports the window it actually covers. A window longer than the source keeps
(90 days for LookupEvents, about 30 for Entra logs, 180 for the GitHub audit log), a missing
licence, a region that failed, or Git events that the audit log never returns: all of these
show up in **Coverage** and as `RFX-C-001`. They never show up as "no activity".

## Known limits (v0.1)

- **AWS:** LookupEvents has management events only; S3 object reads and Lambda invokes need a
  trail. The simulator includes identity policies, the permissions boundary and Organization
  SCPs; resource policies, RCPs and session policies aren't evaluated, so a Confirmed grant can
  still be blocked by them.
- **Entra:** sign-ins from Graph may not name the exact secret. When they don't, the report
  says the sign-ins are for the whole app; `--workspace` gives exact matching. Directory audits
  are per app, not per secret.
- **GitHub:** the audit log API needs Enterprise Cloud. Without it, Trace is Unknown. Git events
  are never in audit search.
- Items marked `TODO(verify)` in the code are API details the vendor docs don't state; only a
  lab run can settle them. Everything else was checked against the docs
  ([verification](verification.md)).

## Proof

Each lab emulator writes `ground_truth.jsonl` as it acts. `reflex replay` scores the case
against it: trace recall, children recall, responder contamination, coverage honesty. The
numbers, with denominators and what they were measured on, are in `results-v0.1.md`.
