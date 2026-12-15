"""The Race (v1.0, BUILD_PLAN section 21): an emulated agentic attacker against Reflex, in a
simulation.

The attacker acts against an in-memory world. Its actions become log records in the formats
Sense reads, delivered to Reflex after a delay. Reflex runs its real pipeline on what has
arrived, and its containment changes the same world through the containment allowlist.
Nothing here can reach a network: the only clients are in-memory fakes."""
