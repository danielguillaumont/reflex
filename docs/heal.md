# Heal: rotate the credential, then prove the old one dead

> **Never run against a real account yet.** v0.5 is tested against stubbed APIs only. Heal is
> read-only: it never creates, deploys or deletes a credential.

After containment (v0.4) and rotation, one question is left: does the old credential really
not work any more? `reflex heal verify` answers it from three independent pieces of evidence.

| Evidence | How | Needs |
|---|---|---|
| **Retest** | Ask the provider to authenticate the old secret | `--probe` and the secret itself (`--stdin` or `--from-file`) |
| **Inventory** | Read the provider's own list, with Reflex's read-only identity | The same access as `reflex explain` |
| **Logs** | Successful and failed use after the cut-over | Exported logs and `--cutover` |

```bash
# AWS: give the key ID and the secret, so the retest can sign one call with them.
printf 'AWS_ACCESS_KEY_ID=AKIA...\nAWS_SECRET_ACCESS_KEY=...\n' | \
  uv run reflex heal verify --stdin --probe cloudtrail/*.json.gz --cutover 2026-12-12T10:00:00Z

# Entra: the secret on stdin, plus the tenant and the app.
uv run reflex heal verify --from-file old-secret.txt --probe \
  --entra-tenant <tenant-id> --app-id <app-id>

# GitHub: the token on stdin.
uv run reflex heal verify --stdin --probe < old-token.txt
```

## The rotation playbook

```bash
# Consumers come from the logs before the incident: pass --until with its start.
uv run reflex heal plan cloudtrail/*.json.gz --aws-key-id AKIA... --until 2026-12-11T00:00:00Z

# Later, as each step is done by hand: re-check every open step, read-only.
uv run reflex heal status cloudtrail-since/*.json.gz --state .reflex
```

`heal plan` writes `heal/<fingerprint>/heal.json` and `playbook.md`.

**Consumers** are everything that must get the replacement before the old credential can go.
Logs never name a machine, so Reflex groups use by what they do show:
- AWS keys and GitHub tokens: the user agent without version numbers, so a tool upgrade isn't a
  new consumer.
- Entra secrets: the resource signed in to (`--key-id` names the secret as the sign-in logs do).

A consumer seen from one address, or only inside one network your policy names (`--policy`), is
**confirmed**. One seen from several unnamed addresses is **possible**: one machine that moves,
or several hosts with the same tool. Without `--until`, the incident is in the baseline and an
attacker would be listed too, so Reflex warns.

**Steps**, each with the command a human runs and the check that shows it is done:

| Step | AWS | Entra | GitHub | Done when |
|---|---|---|---|---|
| Contain | `update-access-key --status Inactive` | (v0.4 action) | (none) | A v0.4 action applied, or the inventory shows it inactive, expired or gone |
| Create | `create-access-key` | `az ad app credential reset --append` | GitHub settings | A new credential created after rotation started (inventory; GitHub: the audit log) |
| Deploy, one per consumer | | | | The consumer's latest use is another credential of the same owner |
| Watch | | | | Every deploy is done, and no successful use of the old credential since |
| Delete | `delete-access-key` | `az ad app credential delete` | Delete or revoke | Gone from the inventory (GitHub: the retest is refused) |
| Prove dead | `reflex heal verify --probe` | | | `prove-dead.json` says DEAD |

A step is done only from evidence, and once done it keeps the evidence that closed it. Every
check is written to the playbook's hash-chained ledger. `--offline` skips the inventory reads.
`heal status` exits 0 when every step is done, 5 when some are open, 7 when a prove-dead
result says ALIVE.

An Entra app disabled by v0.4 also stops the new secret. Delete the old secret first, then
re-enable the app with `reflex undo`.

## Off long-lived secrets

The playbook ends with one recommendation per consumer: the replacement that removes the
long-lived secret, with its configuration as JSON and the commands a human runs.

| Consumer | Recommendation |
|---|---|
| GitHub Actions using an AWS key | GitHub's OIDC provider and a role. The trust policy conditions on `token.actions.githubusercontent.com:aud` (`sts.amazonaws.com`) and `:sub`. |
| GitHub Actions using an Entra secret | A federated identity credential: issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`. |
| A server using an AWS key | IAM Roles Anywhere: a trust anchor, a role trusting `rolesanywhere.amazonaws.com`, a profile, and `aws_signing_helper credential-process` on the host. |
| Anything else | Keep a long-lived secret and rotate it on a schedule, with the reason. A recommendation, never a silent default. |

How Reflex tells them apart, from logs alone:
- **GitHub Actions:** the agent says `ci/github-actions`, or every network the consumer used is
  one your policy names with "GitHub" in it. Entra sign-ins carry no user agent, so for Entra
  only the policy's network names can tell.
- **A server:** a non-desktop tool seen from one address, or from addresses used one after
  another (a host that moved). If it runs in AWS, an instance or task role is better. Logs
  can't tell, so the recommendation says so.
- **People and vendors:** a desktop agent, or several addresses used at the same time (an
  egress pool), get "rotate on a schedule".

Logs never name the repository, branch or environment of a GitHub Actions run, so subjects are
placeholders. Repositories created after 2026-07-15, or opted in, use immutable IDs
(`repo:<org>@<org-id>/<repo>@<repo-id>:…`): both forms are printed. An Entra federated
credential with a wrong subject is accepted, and only fails at sign-in, so run the workflow
once before deleting the old secret.

## Revocation debt

```bash
uv run reflex debt --state .reflex --cases cases --heal heal --max-age 90d
```

`reflex debt` writes `debt.md` and `debt.html`: everything left open, oldest first.

| Item | Comes from | Closed by |
|---|---|---|
| ALIVE | `prove-dead.json` | A later DEAD |
| Contained, not proven dead | v0.4 `actions.json` | `heal verify` grading it DEAD, or a playbook for it |
| Left inactive | `prove-dead.json` DEAD with inventory Inactive | The playbook's delete step |
| Containment policy left | v0.4's `AWSRevokeOlderSessions` or `ReflexDenyAll` | `reflex undo` |
| Playbook open | `heal.json` | Every step done |
| Child not cleaned up | v0.1 `case.json` children | Explain seeing it gone ("unknown" stays open) |
| Past the maximum age | v0.1 `case.json` identity | Deletion, or DEAD |
| Short-lived path available | `heal.json` migrations | The playbook closing |
| Human step not done (v3.0) | React's `asks.json`: footholds, deploy keys, webhooks, tokens to remove | `reflex done` |

It reads files only and makes no cloud call: run `reflex heal status` first for fresh
inventory. Any folder it wasn't given is listed under "Not read": a gap is never a clean bill.
Exit 0 when nothing is open, 5 when debt remains, 7 when an old credential still works.

## Verdicts

| Verdict | Meaning | Exit |
|---|---|---|
| **DEAD** | The retest was refused, and the inventory shows it gone, inactive or expired. GitHub keeps no list of classic tokens, so there a refused retest is enough. | 0 |
| **POSSIBLE** | One piece says dead, the other is missing: no `--probe`, or the inventory couldn't be read. | 5 |
| **UNKNOWN** | No evidence either way. | 5 |
| **ALIVE** | The provider accepted the old secret, or still lists it as usable. Treat it as an open incident. | 7 |

Successful use in the logs after `--cutover` stops a DEAD verdict: it becomes POSSIBLE. Find out
when the removal took effect. Failed attempts after the cut-over are reported: someone is
still trying the old secret.

## The retest

The retest is the only call Reflex makes **with** the old secret:
- It runs only with `--probe`.
- It carries Reflex's user agent.
- It is written to the ledger as an outcome and an error code, never a response body.

| Provider | Call | Refused when |
|---|---|---|
| AWS | STS `GetCallerIdentity`, which needs no permission | An authentication error (`UnrecognizedClientException`, `InvalidClientTokenId`, `SignatureDoesNotMatch`) |
| Entra | A client-credentials token request | `invalid_client`, or `AADSTS7000215` (invalid secret), `7000222` (expired) or `7000112` (app disabled) |
| GitHub | `GET /user` | HTTP 401 |

If an Entra secret still works, the token endpoint returns a live access token. Reflex drops it
unread and reports ALIVE.

For AWS, Reflex normally drops the secret access key and keeps only the key ID. With `--probe`,
it keeps the secret in memory to sign that one call.

Results go to `heal/<fingerprint>/prove-dead.json`, with a hash-chained `ledger.jsonl`.

## What it can't see

- AWS's last-used data has no documented delay, so it counts as evidence, never proof.
- GitHub lists fine-grained tokens only to a GitHub App, and only by the token's ID. Without
  that, a refused retest of a fine-grained token is POSSIBLE.
- The exact AWS error codes for an inactive and for a deleted key are still to be checked in a
  lab (`TODO(verify)` in `heal/retest.py`).
