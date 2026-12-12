"""Which actions this version of Reflex can carry out. R1 builds the rails only: no executor
exists yet, so every due action is held with "no executor for … in this version"."""

from __future__ import annotations

from reflex_responder.react.queue import Executor


def available() -> dict[str, Executor]:
    return {}
