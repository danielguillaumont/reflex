"""What each race starts from: the leaked credential, its normal life before the leak, and the
attacker's plan (BUILD_PLAN 21.1)."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial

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
    ua: str = attack.AGENT_UA  # v3.0 camouflage
    decoys: tuple[Held, ...] = field(default_factory=tuple)  # v3.0 flooder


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


# -- v3.0: the contested race (BUILD_PLAN 23.2) -------------------------------------------------

PROD = {  # production users the framer doesn't hold, each with a key and a service host
    "payments-api": ("AKIA" + "RACE000P1EXAMPLE", "198.51.100.50"),  # fake, labelled
    "orders-api": ("AKIA" + "RACE000P2EXAMPLE", "198.51.100.51"),  # fake, labelled
}
PROD_UA = "aws-sdk-go-v2/1.30.0 os/linux lang/go#1.23 md/GOOS#linux"
PROD_CALLS = (("s3", "PutObject"), ("sqs", "SendMessage"), ("dynamodb", "PutItem"))
DECOYS = tuple("AKIA" + f"RACE000D{i}EXAMPLE" for i in range(1, 5))  # fake, labelled
SLEEP = timedelta(days=2)  # how long the sleeper uses the key quietly before it moves


def _prod_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    _ci_history(logs, rng, start, end)
    for user, (key, host) in PROD.items():
        for day in _days(start, end):
            for _ in range(rng.randint(6, 12)):
                t = day + timedelta(hours=rng.uniform(0, 24))
                service, name = rng.choice(PROD_CALLS)
                if start <= t < end:
                    logs.aws(t, user_identity(key, user), service, name, host, PROD_UA)


def _prod_keys(world: World, start: datetime) -> None:
    _ci_key(world, start)
    for user, (key, _) in PROD.items():
        world.add_key(key, user, start)


def _decoy_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """The decoys are other CI keys in the same leaked file, each with a normal life of its own."""
    _ci_history(logs, rng, start, end)
    for n, key in enumerate(DECOYS, 1):
        for day in _days(start, end):
            t = day + timedelta(hours=rng.uniform(8, 19))
            for service, name in DEPLOY_CALLS[:4]:
                if start <= t < end:
                    logs.aws(t, user_identity(key, f"ci-report-{n}"), service, name, CI_HOST, CI_UA)
                t += timedelta(seconds=rng.uniform(0.5, 3))


def _decoy_keys(world: World, start: datetime) -> None:
    _ci_key(world, start)
    for n, key in enumerate(DECOYS, 1):
        world.add_key(key, f"ci-report-{n}", start)


def _sleeper_history(logs: Logs, rng: random.Random, start: datetime, end: datetime) -> None:
    """The key's normal life, and for the last two days the attacker's quiet use of it: a
    look a few times a day, from its own address with its own tool."""
    _ci_history(logs, rng, start, end)
    who = user_identity(LEAKED_KEY, CI_USER)
    for day in _days(end - SLEEP, end):
        for _ in range(3):
            t = day + timedelta(hours=rng.uniform(0, 24))
            for service, name in (("sts", "GetCallerIdentity"), ("s3", "ListBuckets")):
                if end - SLEEP <= t < end:
                    logs.aws(t, who, service, name, attack.ATTACKER_NET + "66", attack.AGENT_UA)
                t += timedelta(seconds=rng.uniform(1, 5))


def _contested(name: str) -> Scenario:
    leaked = Held(LEAKED_KEY, "aws_key", EPOCH, user=CI_USER)
    if name == "camouflage":
        return Scenario(name, leaked, attack.camouflage(), _ci_key, _ci_history,
                        ua=attack.CAMOUFLAGE_UA)  # fmt: skip
    if name == "framer":
        return Scenario(name, leaked, attack.framer(tuple(PROD)), _prod_keys, _prod_history)
    if name == "flooder":
        decoys = tuple(
            Held(k, "aws_key", EPOCH, user=f"ci-report-{n}", decoy=True)
            for n, k in enumerate(DECOYS, 1)
        )
        return Scenario(name, leaked, attack.flooder(DECOYS), _decoy_keys, _decoy_history,
                        decoys=decoys)  # fmt: skip
    if name == "blinder":
        return Scenario(name, leaked, attack.blinder(), _ci_key, _ci_history)
    if name == "sleeper":
        return Scenario(name, leaked, attack.aws_smash(), _ci_key, _sleeper_history)
    return Scenario(name, leaked, attack.persister(), _ci_key, _ci_history)


ADVERSARIES = ("camouflage", "framer", "flooder", "blinder", "sleeper", "persister")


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
SCENARIOS.update({name: partial(_contested, name) for name in ADVERSARIES})
