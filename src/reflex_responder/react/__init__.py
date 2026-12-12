"""v0.4 React: carry out Tier 1 containment, with undo (BUILD_PLAN 19).

The only package allowed to build a client that can change a cloud account (tested). Every
action passes the guards in ``guards.py`` at the moment it is carried out, and every call goes
through the containment allowlist in ``safety.py``."""
