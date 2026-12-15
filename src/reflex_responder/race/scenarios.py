"""What each race starts from: the leaked credential, its normal life before the leak, and the
attacker's plan (BUILD_PLAN 21.1)."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from reflex_responder.corpus.org import DEPLOY_CALLS, fake_github_token, hashed_token
from reflex_responder.corpus.records import Logs, user_identity
from reflex_responder.race import attack
from reflex_responder.race.attack import Held, Plan
from reflex_responder.race.world import EPOCH, World

CI_HOST = "198.51.100.40"
CI_UA = "aws-cli/2.30.1 md/command#deploy ci/github-actions"
CI_USER = "ci-deployer"
LEAKED_KEY = "AKIA" + "RACE00001EXAMPLE"  # fake, labelled; split so scanners skip it
APP_ID = "00000000-0000-4000-8000-0000000000c1"
APP_SECRET = "00000000-0000-4000-8000-0000000000c2"  # noqa: S105 - a keyId, not a secret
APP_EGRESS = ("198.51.100.100", "198.51.100.101")
ORG = "race-org"
BOT = "race-ci-bot"
GITHUB_UA = "octokit-rest.js/21.0.0 ci/github-actions"
TOKEN_HASH = hashed_token(fake_github_token(random.Random("race:github-token")))  # noqa: S311


@dataclass
class Scenario:
    name: str
    leaked: Held
    plan: Plan
    setup: Callable[[World, datetime], None]
    history: Callable[[Logs, random.Random, datetime, datetime], None]


def _days(start: datetime, end: datetime) -> list[datetime]:
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    out = []
    while day < end:
        out.append(day)
        day += timedelta(days=1)
    return out


def _ci_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """A deploy key's normal life: one to three CI runs a day, each a quick run of calls."""
    for day in _days(start, end):
        for _ in range(rng.randint(1, 3)):
            t = day + timedelta(hours=rng.uniform(8, 19))
            for service, name in DEPLOY_CALLS[: rng.randint(4, len(DEPLOY_CALLS))]:
                if start <= t < end:
                    logs.aws(t, user_identity(LEAKED_KEY, CI_USER), service, name, CI_HOST, CI_UA)
                t += timedelta(seconds=rng.uniform(0.5, 3))


def _app_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """An app's normal life: sign-ins through the day from its two egress addresses."""
    for day in _days(start, end):
        for _ in range(rng.randint(5, 10)):
            t = day + timedelta(hours=rng.uniform(6, 22))
            if start <= t < end:
                logs.signin(t, APP_ID, attack.APP_NAME, APP_SECRET, rng.choice(APP_EGRESS))


def _bot_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """A CI bot's token: a few clones and pull requests a day, from CI."""
    for day in _days(start, end):
        for _ in range(rng.randint(2, 5)):
            t = day + timedelta(hours=rng.uniform(8, 19))
            action = rng.choice(("git.clone", "git.clone", "pull_request.create"))
            if start <= t < end:
                logs.github(t, TOKEN_HASH, BOT, action, CI_HOST, GITHUB_UA, f"{ORG}/app")


def _ci_key(world: World, start: datetime) -> None:
    world.add_key(LEAKED_KEY, CI_USER, start)


def _app(world: World, start: datetime) -> None:
    world.add_secret(APP_SECRET, APP_ID)


def _bot(world: World, start: datetime) -> None:
    world.add_token(TOKEN_HASH)


def _aws(name: str, plan: Plan) -> Scenario:
    return Scenario(name, Held(LEAKED_KEY, "aws_key", EPOCH, user=CI_USER), plan, _ci_key,
                    _ci_history)  # fmt: skip


SCENARIOS: dict[str, Callable[[], Scenario]] = {
    "minimal": lambda: _aws("minimal", attack.minimal()),
    "aws-smash": lambda: _aws("aws-smash", attack.aws_smash()),
    "aws-llmjack": lambda: _aws("aws-llmjack", attack.aws_llmjack()),
    "entra-app": lambda: Scenario(
        "entra-app",
        Held(APP_SECRET, "entra_secret", EPOCH, app_id=APP_ID),
        attack.entra_app(),
        _app,
        _app_history,
    ),
    "github-pat": lambda: Scenario(
        "github-pat",
        Held(TOKEN_HASH, "github_token", EPOCH, actor=BOT),
        attack.github_pat(ORG),
        _bot,
        _bot_history,
    ),
}
PROFILES = ("aws-smash", "aws-llmjack", "entra-app", "github-pat")
