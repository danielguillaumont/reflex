# React: contain, with undo

> **Never run against a real account yet.** v0.4 is tested against stubbed and fake APIs only
> ([results](results-v0.4.md)). Try it in a lab account first, with a never-list that covers
> everything you can't afford to lose.

React mode carries out the **Tier 1** actions that shadow mode only recorded. Each one can be
undone with one command:

| Action | What it does | Undo |
|---|---|---|
| `aws.deactivate_access_key` | Sets the access key to `Inactive` | Sets it back to `Active` |
| `aws.deny_all_inline` | Adds the inline policy `ReflexDenyAll` (deny everything) to the IAM user | Deletes it |
| `aws.revoke_role_sessions` | Adds `AWSRevokeOlderSessions` to the role: sessions issued before now are denied | Deletes it, or restores the one that was there |
| `entra.disable_service_principal` | Sets the app's service principal to `accountEnabled: false` | Sets it back to `true` |

Tier 2 actions (`entra.remove_client_secret`, `github.revoke_token`) can't be undone. Reflex never
carries them out. It prints the exact command for a human.

## Set up

1. Create the `ReflexContain` role and the containment app ([permissions](permissions.md)). Keep
   them apart from `ReflexReadOnly`.
2. Write a react policy. Start from `src/reflex_responder/react/example.yaml`:
   - `mode: react`;
   - a `scope` listing the accounts and tenants Reflex may act in;
   - a never-list that covers Reflex's own roles (`arn:aws:iam::*:role/Reflex*`) and your
     break-glass identities.
3. Check it. `reflex policy check` lists every action the policy can take, and where:

```bash
uv run reflex policy check reflex.yaml
```

## Run

```bash
# Queue: run Sense on the new logs, decide, and queue each would_act decision.
uv run reflex react cloudtrail/*.json.gz signins.json --policy reflex.yaml \
  --honey honey.yaml --leaks gitleaks-report.json --entra-tenant <tenant-id>

# See the queue (and the ledger).
uv run reflex actions --ledger

# A human can stop or hurry an action inside the ratify window.
uv run reflex veto RFX-X-1a2b3c4d5e --reason "the nightly export job"
uv run reflex approve RFX-X-1a2b3c4d5e --reason "confirmed with the owner"

# Tier 2 steps a human takes (removing a foothold, a deploy key): mark each done once taken.
uv run reflex done RFX-K-1a2b3c4d5e --reason "deleted IAM user svc-backup"

# On a schedule (cron, CI): carry out what is due.
uv run reflex react --apply-due --execute --policy reflex.yaml --aws-profile reflex-contain

# Put it back.
uv run reflex undo RFX-X-1a2b3c4d5e --execute --aws-profile reflex-contain
```

Without `--execute`, `--apply-due` and `undo` are dry runs.

React prints each Tier 2 step with the command to run, and records it in `asks.json` in the
state folder (v3.0). It stays open, on the debt page too, until someone runs `reflex done`;
the ledger records the ask and who closed it.

## The guards

Every action passes these checks **when it is carried out**, not only when it was decided:

1. **Kill switch.** A `STOP` file in the state folder (`reflex actions --stop`), or
   `REFLEX_STOP=1`. It holds every action; undo still works.
2. **`--execute`.**
3. **`mode: react`** in the policy given now.
4. **A target read from the alert.** The account and user from the ARN, the role from the
   session, the app ID from the sign-in. The Entra tenant comes only from `--entra-tenant`,
   never from the scope. Root keys are never touched.
5. **Tier 1 only.**
6. **Scope:** the account or tenant is listed.
7. **Never-list.**
8. **Caps:** actions applied in the last hour and day.

Guards 4 to 7 refuse for good (status `refused`). Guards 1 to 3 and the caps hold the action
for the next run.

An action **outbreak mode** queued (v5.0, [outbreak.md](outbreak.md#outbreak-mode)) passes
guards 1 to 7 the same way. In place of guard 8 it needs: a declaration still in force that lists
its credential as Confirmed, exactly; no earlier wave still pending; and room in
`caps.outbreak` (per hour; 0, the default, holds it for ever). It never uses the normal caps,
and alert actions never use `caps.outbreak`.

Then each action:
1. reads the target's current state (already contained: `noop`);
2. makes the one call in BUILD_PLAN 19.5;
3. reads the state again to verify it;
4. records the before and after state.

A failure is recorded with the provider's error code and never retried blindly.

## State

`--state` (default `.reflex/`) holds:
- `actions.json`: every action and its history;
- `ledger.jsonl`: a hash-chained record of every queue event and cloud call, digests only;
- the optional `STOP` file.
- `outbreak.json` (v5.0): the outbreak declaration, while there is one.

A ledger that has been edited stops every command.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing failed. |
| 6 | An action failed, or a guard refused or held one (a dry run is not a failure). |
