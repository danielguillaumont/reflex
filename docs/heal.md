# Heal: prove the old credential is dead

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
