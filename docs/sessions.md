# Sessions (v8.0)

When a person is phished rather than a key leaked, the attacker doesn't hold a password. It holds
what the sign-in left behind: an Entra device whose Primary Refresh Token survives a password
reset, an MFA method of its own, refresh-token sessions, a GitHub OAuth token with `workflow`
scope, an IAM Identity Center portal session and the role credentials it gave out. Device code
phishing produced all of these in 2026 without a fake domain or a stolen password.
`reflex sessions` finds them per person, and plans their eviction in an order that holds. Files
only: Reflex revokes, deletes and resets nothing; every step is a person's. Research:
[landscape-v8.md](landscape-v8.md).

## 1. Scope

```bash
uv run reflex sessions scope entra-signins.json entra-audit.json github-audit.jsonl \
  identity-center.cloudtrail.json --users users.json --incident incident.yaml --out sessions/
```

Give Reflex the exports you have; each one not given is a gap.

| Export | How | What it shows |
|---|---|---|
| Entra sign-ins | Graph `auditLogs/signIns` (beta), people's interactive and non-interactive sign-ins, as `{"value": [...]}` | Device code sign-ins, sessions, the networks each session is used from, sign-ins with a device's token |
| Entra audit | Graph `auditLogs/directoryAudits`, as `{"value": [...]}` | Devices registered, owners added, security info registered |
| GitHub audit log | The enterprise or org audit log as JSON lines, with IP disclosure on | Each OAuth token by its hashed token, app and scopes |
| CloudTrail | IAM Identity Center events (`CreateToken`, `GetRoleCredentials`) | Portal sessions and role credentials, by Identity Center user ID |

`users.json` joins one person's identities across providers (fake values):

```json
{"people": [{"name": "alice@example.com", "entra": "00000000-0000-4000-8000-0000000000a1",
             "github": "alice-dev", "aws": "94a8f2c1-0000-4000-8000-0000000000a1"}]}
```

`incident.yaml` is what you know:

```yaml
name: NDA lure, device code phishing
window: {from: 2026-11-20T00:00:00Z, to: 2026-11-27T00:00:00Z}
networks: [203.0.113.0/24]          # where the attacker came from
device_pattern: "^MH-[0-9A-F]{16}$"  # how its devices are named, if known
people: []                           # people known to be phished
```

A person is phished on a device code sign-in, a record from an incident network, or the
incident naming them. After that, in the window (or the next 24 hours with no incident), the
attacker may hold:

| Kind | Provider | What |
|---|---|---|
| `device` | Entra | A device registered or an owner added; its token survives the password reset |
| `method` | Entra | Security info registered |
| `session` | Entra | The device code sign-in's session, and any session used from an incident network |
| `oauth-token` | GitHub | A token of theirs first used in that time |
| `portal-session` | AWS | An Identity Center token from an incident network or a network they never used |
| `role-session` | AWS | Role credentials obtained the same way |

Confirmed when the record comes from an incident network or a device's name matches the
pattern; Possible when it only follows a phished sign-in in time. With no incident nothing is
Confirmed. A device code sign-in from a person's own network is listed as Possible: some people
use it for real. Exits 5 if anything is Confirmed. `sessions.json` keeps the person's name,
networks and times, and no other part of a sign-in record. No token value is ever read.

Field names were checked against the vendors' docs on 2026-12-17; the ones that weren't
confirmed carry `TODO(verify)` in `sessions/signins.py`.

## 2. Signals

Sense reads people's sign-ins and audit records alongside everything else, but keeps them apart:
no credential detector sees a person's sign-in. Two detectors use them
([detectors.md](detectors.md)):

- `RFX-S-019`, phished sign-in: a person's first device code sign-in. High when it is to the
  Microsoft Authentication Broker or its session is used from another network within the hour.
- `RFX-S-020`, foothold after a risky sign-in: a device, security info or a new GitHub token with
  `workflow` scope within 24 hours of a risky sign-in.

```bash
uv run reflex sense entra-signins.json entra-audit.json github-audit.jsonl --users users.json
```

Without `--users`, a GitHub token can't be joined to its person, and Sense says so. No reversible
action exists for a person's sign-in, so the example policy asks: `entra.evict_person` and
`github.evict_person` are Tier 2 and print `reflex sessions scope`, then `plan`. Twelve fake
people doing ordinary things (`fixtures/sessions/benign`) raise neither. GitHub-only phishing,
with no Entra sign-in before it, raises neither: `reflex sessions scope` finds it from the
incident's networks.
