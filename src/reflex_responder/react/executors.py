"""The executors this version of Reflex has, wired to the state folder's ledger."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from reflex_responder.react import aws, entra
from reflex_responder.react.queue import Executor
from reflex_responder.react.state import State


def _now() -> datetime:
    return datetime.now(UTC)


def available(
    state: State,
    *,
    iam: aws.IamClients | None = None,
    graph: entra.GraphClients | None = None,
    aws_profile: str | None = None,
    clock: Callable[[], datetime] = _now,
) -> dict[str, Executor]:
    """Every executor, logging each cloud call to ``state``'s ledger. Live clients are built
    only when an action is actually carried out, after every guard has passed."""

    def logger(service: str) -> aws.Log:
        def log(op: str, params: dict[str, Any], status: str) -> None:
            state.ledger.append(
                op, service=service, params=params, status=status, mode="react", now=clock()
            )

        return log

    out: dict[str, Executor] = {}
    out.update(aws.executors(iam or aws.LiveIam(aws_profile), logger("aws:iam"), clock))
    out.update(entra.executors(graph or entra.LiveGraph(), logger("entra:graph"), clock))
    return out
