"""v0.5 Heal: rotation playbooks, prove-dead, short-lived migration, revocation debt
(BUILD_PLAN 20).

Heal is read-only. It never creates, deploys or deletes a credential. The only calls made with
the old secret are the prove-dead retests, and they run only with ``--probe``."""
