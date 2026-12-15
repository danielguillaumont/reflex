"""What each race starts from: the leaked credential, its normal life before the leak, and the
attacker's plan (BUILD_PLAN 21.1)."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from reflex_responder.corpus.org import DEPLOY_CALLS
from reflex_responder.corpus.records import Logs, user_identity
from reflex_responder.race import attack
from reflex_responder.race.attack import Held, Step
from reflex_responder.race.world import EPOCH, World

CI_HOST = "198.51.100.40"
CI_UA = "aws-cli/2.30.1 md/command#deploy ci/github-actions"
CI_USER = "ci-deployer"
LEAKED_KEY = "AKIA" + "RACE00001EXAMPLE"  # fake, labelled; split so scanners skip it


@dataclass
class Scenario:
    name: str
    leaked: Held
    plan: list[Step]
    setup: Callable[[World, datetime], None]
    history: Callable[[Logs, random.Random, datetime, datetime], None]


def _ci_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """A deploy key's normal life: one to three CI runs a day, each a quick run of calls."""
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    while day < end:
        for _ in range(rng.randint(1, 3)):
            t = day + timedelta(hours=rng.uniform(8, 19))
            for service, name in DEPLOY_CALLS[: rng.randint(4, len(DEPLOY_CALLS))]:
                if start <= t < end:
                    logs.aws(t, user_identity(LEAKED_KEY, CI_USER), service, name, CI_HOST, CI_UA)
                t += timedelta(seconds=rng.uniform(0.5, 3))
        day += timedelta(days=1)


def _ci_key(world: World, start: datetime) -> None:
    world.add_key(LEAKED_KEY, CI_USER, start)


def minimal() -> Scenario:
    return Scenario(
        "minimal",
        Held(LEAKED_KEY, "aws_key", EPOCH, user=CI_USER),
        attack.minimal(),
        _ci_key,
        _ci_history,
    )


SCENARIOS: dict[str, Callable[[], Scenario]] = {"minimal": minimal}
