# v0.5 results: Heal

> Measured on synthetic data only. Nothing here was run against a real account.

## Consumers (L2)

Held-out seeds 111 to 120 of `reflex corpus generate` (generator version 2, 30 days each).
Consumers are found in each credential's logs before its first attack, as a responder would
see them, and compared with the `consumers` label in `credentials.json`. Short-lived sessions
have no consumers and aren't scored.

| Measure | Result |
|---|---|
| Credentials scored | 579 |
| Labelled consumers | 579 |
| Consumers found | 579 |
| Recall | 579 / 579 |
| Precision | 579 / 579 |
| Graded possible | 449 / 579 |

What this does and doesn't show:
- Tool upgrades, travel, a job moving host, a vendor changing egress and runner pools don't
  split one consumer into several. Attacks, Reflex's own calls and calls an AWS service makes
  for the caller aren't listed as consumers.
- Every corpus credential has exactly one consumer. Two hosts sharing one key **and** one tool
  would be listed as one consumer, graded possible ("one machine that moves, or several hosts
  with the same tool"). The corpus doesn't measure that case.
- Most consumers are graded possible because no policy names the networks: people move between
  office, home and VPN, and Entra apps sign in from egress pools. A policy's `networks` turn
  those into named, confirmed consumers.

On the v0.2 fixtures, every baseline consumer is listed, and no attacker is
(`tests/test_heal_playbook.py`).

## The v0.5 gate (L4)

All rows run in CI on every pull request (`tests/test_heal_gate.py`, `tests/test_heal_prove.py`,
`tests/test_heal_playbook.py`, `tests/test_heal_migrate.py`).

| Gate | Target | Result |
|---|---|---|
| Prove dead | Each grade right; a working credential is never "dead" | Every combination of retest, inventory and log use: a credential the provider accepted, or still lists as usable, is ALIVE every time (0 false "dead") |
| Retest refused | Each v0.2 attack credential, after its v0.4 action and a stubbed delete, is "retested and refused" | aws-burst, honey, llmjacking: DEAD, retested and refused, gone from the inventory. Entra secret and GitHub token: DEAD after the stubbed human delete or revoke. A stolen role session isn't retested: its action is a policy on the role, and the session expires on its own (debt lists the policy) |
| Consumers | 100% on the v0.2 fixtures; held-out recall and precision published | v0.2 fixtures: every consumer, no attacker. Seeds 111 to 120: 579 / 579 and 579 / 579 (above) |
| Debt | Every open item from the v0.4 gate run, oldest first, nothing closed | The 5 applied actions: 4 not proven dead, 1 revoke policy left on a role. Proving one dead and undoing another closes exactly those two |
| Read-only | No Heal code path can write; the old secret is used only by the three retests, behind `--probe`, in the ledger | Heal imports no containment module or write guard; every AWS call it makes is on the read-only list; its only non-GET call is the Entra token probe. Without `--probe`, no retest runs; with it, exactly one runs and is in the ledger |
| Secret hygiene | A token from a working Entra secret never reaches a file, log or report | Checked on every file written and the CLI output, for the token, the secret and anything shaped like a JWT |
| Live | Not measured until a lab exists | Not measured |
