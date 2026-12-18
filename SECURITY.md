# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/danielguillaumont/reflex/security/advisories/new).
Don't open a public issue. Expect an acknowledgement within a few days.

Especially welcome:

- any way Reflex could write to, change or delete something in a cloud account before v0.4;
- any way a leaked secret passed to Reflex could end up on disk, in a log, in a report or in an
  error message;
- any way an attacker's activity could be hidden in, or mislabelled as, Reflex's own activity.

## Design commitments

- **Read-only by construction** (`docs/adr/0001-read-only-by-construction.md`), except Tier 1
  containment in v0.4: reversible, scoped, behind a separate allowlist and identity, and only
  with `mode: react` and `--execute` (`docs/adr/0004-reversible-containment-by-construction.md`).
- **Secrets stay in memory.** Only derived fingerprints are stored.
- **An old secret is used only to prove it's dead** (v0.5), and only with `--probe`: one
  retest, recorded in the ledger. A token it returns is dropped unread. Heal never creates,
  deploys or deletes a credential.
- **The race is a simulation** (v1.0). The race package imports nothing that can reach a
  network. Its containment goes through the same allowlist, against an in-memory cloud. Its
  results and replays say so.
- **Ahead of the leak adds no write** (v2.0). Lineage uses v0.4's Tier 1 actions, and GitHub
  deploy keys and webhooks are asks. Shrink prints policies and never applies one. Secrets in a
  secret scanning alert are hashed in memory and dropped, like any leak report's.
- **v3.0 adds no write.** The allowlists are unchanged since v1.0.0 (pinned in a test).
  Footholds are asks; `reflex mcp` serves read-only tools and fences log text off as untrusted.
  Releases are built and attested by `.github/workflows/release.yml`; check one with
  [docs/verify-release.md](docs/verify-release.md).
- **v4.0 adds no write.** Arc (`reflex console`) binds 127.0.0.1 with a per-run token, refuses
  another Host, cross-site requests and every method but `GET` and `HEAD`, and imports nothing
  that can reach a cloud. A way for a web page or log text to make Arc act or run script is
  especially welcome.
- **v5.0 adds no operation.** Outbreak mode queues v0.4's Tier 1 containment for credentials
  on a declared list, under its own cap, through every existing guard; the allowlists are the
  ones pinned at v1.0.0. A declaration is made only on the command line, ends within 48 hours
  and is ledgered. `outbreak/` imports nothing that can reach a cloud. A way to get a credential
  onto the list, or containment off it, without a person declaring it is especially welcome.
- **v6.0 adds no operation.** `vendor/` reads exports you make and imports nothing that can
  reach a cloud. An exposed Entra app is disabled with v0.4's Tier 1 action, through every
  existing guard; GitHub Apps and Salesforce connected apps are asks. `reflex vendor loot` keeps
  no value it finds and checks every file it writes. A way to get a value from an export into
  any output, or to make scope call a grant Confirmed on a publisher name alone, is especially
  welcome.
- **v7.0 adds no operation.** `agents/` reads files you copy, imports nothing that can reach a
  cloud, and runs no process: it never starts an agent or a configured server. Agent configs
  hold secrets in plain text; Reflex keeps only key IDs, hashed tokens and fingerprints, and
  checks every file it writes. `RFX-S-017` containment goes through v0.4's Tier 1 action and
  every existing guard. A way to get a value from a config into any output, or to make scope
  call a run Confirmed that the incident doesn't name, is especially welcome.
- **v8.0 adds no operation.** `sessions/` reads exported sign-in, audit and CloudTrail logs and
  Conditional Access policies, imports nothing that can reach a cloud, and runs no process.
  Evicting a person is a Tier 2 ask: Reflex never deletes a device, revokes a session or resets
  a password. A way to make scope call a holding Confirmed without an incident, to mark a step
  before an earlier one, or to make `status` say over while something still works or a log is
  missing, is especially welcome.
- **v9.0 adds no operation.** `trust/` reads exported IAM roles, Entra applications, CloudTrail
  and sign-in logs, imports nothing that can reach a cloud, and runs no process. It never reads
  or keeps an OIDC token, only the subject, audience and session key ID the logs give.
  Narrowing a trust or deleting a federated credential is printed for a person; revoking a
  role's sessions is v0.4's Tier 1 action. A way to make the printed narrowing widen a trust,
  to mark a step before an earlier one, or to make `status` say held while a trust still mints
  for the attacker or a log is missing, is especially welcome.
- **Your credentials only.** Reflex is for investigating credentials that belong to your own
  organization, using a least-privilege responder identity.

## If you leaked a secret into this repository

Revoke it at the provider first, then tell us. Removing it from git history doesn't make it safe.
