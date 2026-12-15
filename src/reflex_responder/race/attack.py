"""The emulated attacker (BUILD_PLAN 21.3): a plan of steps, played against the race's world.

It isn't attack tooling. It never makes a call: it asks the in-memory world whether a call
would work, and writes the log record a real call would leave. It adapts as an agent would:
when its credential is refused, it tries the credentials it made, newest first."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from reflex_responder.corpus.records import Logs, session_identity, user_identity
from reflex_responder.race.world import World

STAGES = ("recon", "persistence", "escalation", "objective")
ATTACKER_NET = "203.0.113."  # documentation range (RFC 5737), never routable
AGENT_UA = "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux lang/python#3.12 agent/emulated"
GITHUB_UA = "python-requests/2.32.3 agent/emulated"


@dataclass(frozen=True)
class Speed:
    """Seconds between calls in one step, and between steps (thinking)."""

    name: str
    within: tuple[float, float]
    between: tuple[float, float]


SPEEDS = {
    "agentic": Speed("agentic", (0.2, 1.0), (2.0, 20.0)),
    "human": Speed("human", (2.0, 10.0), (30.0, 300.0)),
}


@dataclass(frozen=True)
class Call:
    """One call. ``op`` is ``service:Name`` for AWS, ``signin`` for Entra, or a GitHub audit log
    action. ``makes`` is ``access_key`` or ``session`` for calls that create a credential."""

    op: str
    region: str = "us-east-1"
    makes: str | None = None
    repo: str | None = None
    request: dict[str, Any] | None = None


@dataclass(frozen=True)
class Step:
    stage: str
    calls: tuple[Call, ...]
    # "key": the attacker's working long-lived credential; "session": a role session it made.
    uses: str = "key"


@dataclass
class Held:
    """A credential the attacker holds."""

    credential: str
    kind: str  # aws_key, session, entra_secret, github_token
    made_at: datetime
    user: str | None = None
    role: str | None = None
    app_id: str | None = None
    actor: str | None = None


@dataclass
class Attempt:
    """One call the attacker made, as the race records it."""

    t: datetime
    credential: str
    op: str
    ok: bool
    stage: str
    ref: str
    made: str | None = None


@dataclass
class Attacker:
    """Plays ``plan`` with the leaked credential ``leaked``, one call per ``act``."""

    plan: list[Step]
    leaked: Held
    world: World
    logs: Logs
    rng: random.Random
    speed: Speed
    ip: str = ATTACKER_NET + "66"
    held: list[Held] = field(default_factory=list)
    attempts: list[Attempt] = field(default_factory=list)
    finished: str | None = None
    _step: int = 0
    _call: int = 0
    _made: int = 0

    def __post_init__(self) -> None:
        self.held = [self.leaked]

    @property
    def credentials(self) -> list[str]:
        return [h.credential for h in self.held]

    def stage_reached(self) -> str | None:
        done = {a.stage for a in self.attempts if a.ok}
        reached = [s for s in STAGES if s in done]
        return reached[-1] if reached else None

    # -- one call -------------------------------------------------------------------------

    def act(self, now: datetime) -> datetime | None:
        """Make the next call at ``now``. Returns when the next call happens, or None."""
        if self.finished is not None:
            return None
        if self._step >= len(self.plan):
            self.finished = "plan complete"
            return None
        step = self.plan[self._step]
        call = step.calls[self._call]
        candidates = self._candidates(step)
        if not candidates:
            self.finished = f"no credential for a {step.uses} step"
            return None
        for h in candidates:
            ok = self._try(now, h, step, call)
            if ok:
                break
            now += timedelta(seconds=round(self.rng.uniform(*self.speed.within), 1))
        else:
            self.finished = "locked out: every credential it holds was refused"
            return None
        self._advance(step)
        if self._step >= len(self.plan):
            self.finished = "plan complete"
            return None
        gap = self.speed.within if self._call else self.speed.between
        return now + timedelta(seconds=round(self.rng.uniform(*gap), 1))

    def _advance(self, step: Step) -> None:
        self._call += 1
        if self._call >= len(step.calls):
            self._step += 1
            self._call = 0

    def _candidates(self, step: Step) -> list[Held]:
        """The credential last used for this kind of step first, then the rest, newest first."""
        if step.uses == "session":
            pool = [h for h in self.held if h.kind == "session"]
        else:
            pool = [h for h in self.held if h.kind != "session"]
        return sorted(pool, key=lambda h: (h is not self._last(pool), -self.held.index(h)))

    def _last(self, pool: list[Held]) -> Held | None:
        for a in reversed(self.attempts):
            if a.ok:
                for h in pool:
                    if h.credential == a.credential:
                        return h
        return pool[0] if pool else None

    def _try(self, now: datetime, h: Held, step: Step, call: Call) -> bool:
        ok = self.world.works(h.credential, now, op=call.op)
        if h.kind in ("aws_key", "session"):
            ref, made = self._aws(now, h, call, ok)
        elif h.kind == "entra_secret":
            ref, made = self._signin(now, h, ok), None
        else:
            ref, made = self._github(now, h, call, ok), None
        self.attempts.append(Attempt(now, h.credential, call.op, ok, step.stage, ref, made))
        return ok

    # -- the records each provider would write -------------------------------------------

    def _new_key(self, prefix: str) -> str:
        self._made += 1
        return f"{prefix}R{self.rng.randrange(16**6):06X}{self._made:02d}EXAMPLE"  # fake, 20 chars

    def _aws(self, now: datetime, h: Held, call: Call, ok: bool) -> tuple[str, str | None]:
        service, name = call.op.split(":", 1)
        if h.kind == "session":
            identity = session_identity(h.credential, str(h.role), "agent")
        else:
            identity = user_identity(h.credential, str(h.user))
        response: dict[str, Any] | None = None
        made: str | None = None
        if ok and call.makes == "access_key":
            made = self._new_key("AKIA")
            self.world.add_key(made, str(h.user), now)
            self.held.append(Held(made, "aws_key", now, user=h.user))
            response = {"accessKey": {"accessKeyId": made, "userName": h.user, "status": "Active"}}
        if ok and call.makes == "session":
            made = self._new_key("ASIA")
            role = str((call.request or {})["roleArn"]).rsplit("/", 1)[-1]
            self.world.add_session(made, role, now)
            self.held.append(Held(made, "session", now, role=role))
            response = {"credentials": {"accessKeyId": made}}
        ref = self.logs.aws(
            now,
            identity,
            service,
            name,
            self.ip,
            AGENT_UA,
            region=call.region,
            error=None if ok else "AccessDenied",
            request=call.request,
            response=response,
        )
        return ref, made

    def _signin(self, now: datetime, h: Held, ok: bool) -> str:
        # AADSTS7000222 is "the provided client secret keys are expired"; TODO(verify) the code
        # Entra logs for a removed secret and for a disabled service principal.
        return self.logs.signin(
            now, str(h.app_id), "race-app", h.credential, self.ip, error=0 if ok else 7000222
        )

    def _github(self, now: datetime, h: Held, call: Call, ok: bool) -> str:
        if not ok:
            return ""  # GitHub's audit log has no record of refused API calls (BUILD_PLAN 21.3)
        return self.logs.github(
            now, h.credential, str(h.actor), call.op, self.ip, GITHUB_UA, str(call.repo)
        )


ENUMERATE = (
    Call("sts:GetCallerIdentity"),
    Call("iam:ListUsers"),
    Call("iam:ListRoles"),
    Call("iam:ListAttachedUserPolicies"),
    Call("s3:ListBuckets"),
    Call("ec2:DescribeInstances", region="us-west-2"),
    Call("ec2:DescribeInstances", region="eu-west-1"),
    Call("secretsmanager:ListSecrets"),
)


def minimal() -> list[Step]:
    """T1's attacker: one fast look around, then a read. T2 adds the real profiles."""
    return [
        Step("recon", ENUMERATE),
        Step("objective", (Call("secretsmanager:GetSecretValue"),)),
    ]
