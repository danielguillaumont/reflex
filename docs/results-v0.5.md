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
