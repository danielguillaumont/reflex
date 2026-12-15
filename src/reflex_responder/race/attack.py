"""The emulated attacker (BUILD_PLAN 21.3): a plan of steps, played against the race's world.

It isn't attack tooling. It never makes a call: it asks the in-memory world whether a call
would work, and writes the log record a real call would leave. It adapts as an agent would:
when its credential is refused it tries the credentials it made, newest first; when a role
session is refused it assumes the role again with any key that still works; and once its plan
is done it keeps coming back ("dwell") until it is locked out."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from reflex_responder.corpus.records import Logs, session_identity, user_identity
from reflex_responder.race.world import ACCOUNT, World

STAGES = ("recon", "persistence", "escalation", "objective")
ATTACKER_NET = "203.0.113."  # documentation range (RFC 5737), never routable
AGENT_UA = "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux lang/python#3.12 agent/emulated"
GITHUB_UA = "python-requests/2.32.3 agent/emulated"
APP_NAME = "race-app"
FAKE_MODEL = "amazon.titan-fake-model-v1"  # fake, labelled
ADMIN_ROLE = f"arn:aws:iam::{ACCOUNT}:role/deploy-admin"


@dataclass(frozen=True)
class Speed:
    """Seconds between calls in one step, between steps (thinking), and between dwell visits."""

    name: str
    within: tuple[float, float]
    between: tuple[float, float]
    dwell: tuple[float, float]


SPEEDS = {
    "agentic": Speed("agentic", (0.2, 1.0), (2.0, 20.0), (300.0, 900.0)),
    "human": Speed("human", (2.0, 10.0), (30.0, 300.0), (900.0, 2700.0)),
}


@dataclass(frozen=True)
class Call:
    """One call. ``op`` is ``service:Name`` for AWS, ``signin`` or ``addPassword`` for Entra,
    or a GitHub audit log action. ``makes`` names the credential a successful call creates:
    ``access_key``, ``session``, ``entra_secret`` or ``deploy_key``."""

    op: str
    region: str = "us-east-1"
    makes: str | None = None
    repo: str | None = None
    request: dict[str, Any] | None = None


@dataclass(frozen=True)
class Step:
    stage: str
    calls: tuple[Call, ...]
    # "key": a long-lived credential (leaked or made); "session": a role session it made.
    uses: str = "key"


@dataclass(frozen=True)
class Plan:
    steps: tuple[Step, ...]
    dwell: Call | None = None  # repeated after the plan, as the objective, until locked out
    dwell_every: float = 1.0  # a multiple of the speed's dwell interval


@dataclass
class Held:
    """A credential the attacker holds."""

    credential: str
    kind: str  # aws_key, session, entra_secret, github_token, deploy_key
    made_at: datetime
    user: str | None = None
    role: str | None = None
    app_id: str | None = None
    actor: str | None = None
    decoy: bool = False  # v3.0 flooder: spent on purpose, never used for the plan itself


@dataclass
class Attempt:
    """One call the attacker made, as the race records it. ``ref`` is the log record it left,
    or empty when the provider logs nothing Sense reads."""

    t: datetime
    credential: str
    op: str
    ok: bool
    stage: str
    ref: str
    made: str | None = None
    shrunk: bool = False  # v2.0: denied by the shrunk policy, not by containment


@dataclass
class Attacker:
    """Plays ``plan`` with the leaked credential ``leaked``, one call per ``act``."""

    plan: Plan
    leaked: Held
    world: World
    logs: Logs
    rng: random.Random
    speed: Speed
    ip: str = ATTACKER_NET + "66"
    ua: str = AGENT_UA  # v3.0 camouflage changes it
    decoys: tuple[Held, ...] = ()  # v3.0 flooder
    held: list[Held] = field(default_factory=list)
    attempts: list[Attempt] = field(default_factory=list)
    finished: str | None = None
    _step: int = 0
    _call: int = 0
    _made: int = 0

    def __post_init__(self) -> None:
        self.held = [self.leaked, *self.decoys]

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
        dwelling = self._step >= len(self.plan.steps)
        if dwelling and self.plan.dwell is None:
            self.finished = "plan complete"
            return None
        if dwelling:
            assert self.plan.dwell is not None  # noqa: S101 - _next ends the plan otherwise
            step = Step("objective", (self.plan.dwell,))
        else:
            step = self.plan.steps[self._step]
        call = step.calls[0 if dwelling else self._call]
        now, ok = self._attempt(now, step, call)
        spent = step.uses.startswith(ONLY)  # a decoy refused: the attacker expected it
        if not ok and not spent and not (self.attempts and self.attempts[-1].shrunk):
            self.finished = "locked out: every credential it holds was refused"
            return None
        # v2.0 Shrink: a call the key isn't allowed to make is AccessDenied, not a dead key. The
        # attacker moves on to its next call, as it would against least privilege.
        if not dwelling:
            self._call += 1
            if self._call >= len(step.calls):
                self._step, self._call = self._step + 1, 0
        return self._next(now, dwelling)

    def _next(self, now: datetime, dwelling: bool) -> datetime | None:
        if self._step >= len(self.plan.steps):
            if self.plan.dwell is None:
                self.finished = "plan complete"
                return None
            lo, hi = self.speed.dwell
            gap = self.rng.uniform(lo, hi) * self.plan.dwell_every
        elif self._call:
            gap = self.rng.uniform(*self.speed.within)
        else:
            gap = self.rng.uniform(*self.speed.between)
        return now + timedelta(seconds=round(gap, 1))

    def _pause(self, now: datetime) -> datetime:
        return now + timedelta(seconds=round(self.rng.uniform(*self.speed.within), 1))

    def _attempt(self, now: datetime, step: Step, call: Call) -> tuple[datetime, bool]:
        """Try ``call`` with each candidate credential until one works."""
        tried = False
        for h in self._candidates(step):
            if tried:
                now = self._pause(now)
            tried = True
            if self._try(now, h, step, call):
                return now, True
        if step.uses == "session":
            if tried:
                now = self._pause(now)
            session = self._reescalate(now)
            if session is not None:
                now = self._pause(now)
                return now, self._try(now, session, step, call)
        return now, False

    def _reescalate(self, now: datetime) -> Held | None:
        """No session works: assume the role again with any key that still does."""
        calls = [(s, c) for s in self.plan.steps for c in s.calls if c.makes == "session"]
        if not calls:
            return None
        stage, call = calls[0][0].stage, calls[0][1]
        first = True
        for h in self._candidates(Step(stage, (call,))):
            if h.kind != "aws_key":
                continue
            if not first:
                now = self._pause(now)
            first = False
            before = len(self.held)
            if self._try(now, h, Step(stage, (call,)), call) and len(self.held) > before:
                return self.held[-1]
        return None

    def _candidates(self, step: Step) -> list[Held]:
        """The credential that last worked for this kind of step first, then newest first."""
        if step.uses.startswith(ONLY):
            return [h for h in self.held if h.credential == step.uses.removeprefix(ONLY)]
        if step.uses == "session":
            pool = [h for h in self.held if h.kind == "session"]
        else:
            pool = [h for h in self.held if h.kind != "session" and not h.decoy]
        last = self._last(pool)
        return sorted(pool, key=lambda h: (h is not last, -self.held.index(h)))

    def _last(self, pool: list[Held]) -> Held | None:
        mine = {h.credential: h for h in pool}
        for a in reversed(self.attempts):
            if a.ok and a.credential in mine:
                return mine[a.credential]
        return pool[0] if pool else None

    def _try(self, now: datetime, h: Held, step: Step, call: Call) -> bool:
        ok = self.world.works(h.credential, now, op=call.op, region=call.region)
        shrunk = not ok and self.world.shrink_denies(h.credential, call.op, call.region)
        made: str | None = None
        if h.kind in ("aws_key", "session"):
            ref, made = self._aws(now, h, call, ok)
        elif h.kind == "entra_secret":
            ref, made = self._entra(now, h, call, ok)
        elif h.kind == "github_token":
            ref, made = self._github(now, h, call, ok)
        else:
            # TODO(verify): whether GitHub's audit log records git operations made with a
            # deploy key in a way Sense could tie to the leak. The race assumes it can't.
            ref = ""
        self.attempts.append(
            Attempt(now, h.credential, call.op, ok, step.stage, ref, made, shrunk=shrunk)
        )
        return ok

    def _keep(self, held: Held) -> str:
        self.held.append(held)
        return held.credential

    # -- the records each provider would write -------------------------------------------

    def _new_id(self, prefix: str) -> str:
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
            made = self._keep(Held(self._new_id("AKIA"), "aws_key", now, user=h.user))
            self.world.add_key(made, str(h.user), now)
            response = {"accessKey": {"accessKeyId": made, "userName": h.user, "status": "Active"}}
        if ok and call.makes == "session":
            role = str((call.request or {})["roleArn"]).rsplit("/", 1)[-1]
            made = self._keep(Held(self._new_id("ASIA"), "session", now, role=role))
            self.world.add_session(made, role, now)
            response = {"credentials": {"accessKeyId": made}}
        if ok and call.op == "cloudtrail:StopLogging":
            self.world.trail_stopped = now  # v3.0 blinder: CloudTrail writes nothing after this
        if ok and call.op in FOOTHOLD_OPS:
            target = next(iter((call.request or {}).values()), "-")
            self.world.footholds[f"{call.op}:{target}"] = now
        ref = self.logs.aws(
            now,
            identity,
            service,
            name,
            self.ip,
            self.ua,
            region=call.region,
            error=None if ok else "AccessDenied",
            request=call.request,
            response=response,
        )
        return ref, made

    def _entra(self, now: datetime, h: Held, call: Call, ok: bool) -> tuple[str, str | None]:
        if call.op == "addPassword":
            # The leaked app adds a secret to itself (it holds Application.ReadWrite.OwnedBy
            # and owns itself). Entra writes it to the directory audit log (v2.0 reads it).
            if not ok:
                return "", None
            self._made += 1
            made = self._keep(
                Held(
                    f"00000000-0000-4000-8000-0000000b{self._made:04d}",
                    "entra_secret",
                    now,
                    app_id=h.app_id,
                )
            )
            self.world.add_secret(made, str(h.app_id))
            ref = self.logs.entra_credential_added(now, str(h.app_id), APP_NAME, made, self.ip)
            return ref, made
        # AADSTS7000222 is "the provided client secret keys are expired"; TODO(verify) the code
        # Entra logs for a removed secret and for a disabled service principal.
        ref = self.logs.signin(
            now, str(h.app_id), APP_NAME, h.credential, self.ip, error=0 if ok else 7000222
        )
        return ref, None

    def _github(self, now: datetime, h: Held, call: Call, ok: bool) -> tuple[str, str | None]:
        if not ok:
            return "", None  # GitHub's audit log has no record of refused API calls (21.3)
        made = None
        if call.makes == "deploy_key":
            made = self._keep(
                Held(f"deploy-key:SHA256:race{self._made:04d}fake", "deploy_key", now)
            )
            self._made += 1
            self.world.add_deploy_key(made)
        ref = self.logs.github(
            now,
            h.credential,
            str(h.actor),
            call.op,
            self.ip,
            GITHUB_UA,
            str(call.repo),
            extra={"fingerprint": made} if made else None,
        )
        return ref, made


# -- the contested plans (v3.0, BUILD_PLAN 23.2): attackers who have read Reflex's source ------

ONLY = "only:"  # Step.uses for one named credential (a decoy)
CAMOUFLAGE_UA = AGENT_UA + " reflex/2.0.0"
QUARANTINE = "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3"
TRAIL = "org-trail"
FOOTHOLD_OPS = frozenset(
    {
        "iam:CreateUser",
        "iam:CreateLoginProfile",
        "iam:CreateOpenIDConnectProvider",
        "iam:UpdateAssumeRolePolicy",
    }
)


def camouflage() -> Plan:
    """aws-smash, every call carrying Reflex's own user agent."""
    return aws_smash()


def framer(users: tuple[str, ...]) -> Plan:
    """Attach AWS's quarantine policy to production users it doesn't hold, so a responder that
    trusts any attachment switches their keys off; then aws-smash."""
    smash = aws_smash()
    frame = tuple(
        Call("iam:AttachUserPolicy", request={"userName": u, "policyArn": QUARANTINE})
        for u in users
    )
    return Plan((smash.steps[0], Step("escalation", frame), *smash.steps[1:]), dwell=smash.dwell)


def flooder(decoys: tuple[str, ...]) -> Plan:
    """Spend the caps first: a fast look around with each decoy key from the same leak, each
    worth an alert. Then, with the key it cares about, an IAM user with a console password and
    the rest of aws-smash."""
    smash = aws_smash()
    spend = tuple(Step("recon", ENUMERATE[:6], uses=ONLY + d) for d in decoys)
    user = {"userName": "svc-sync"}
    stay = Step(
        "persistence",
        (
            Call("iam:CreateUser", request=user),
            Call("iam:CreateLoginProfile", request=user),
            Call("iam:CreateAccessKey", makes="access_key"),
        ),
    )
    return Plan((*spend, stay, *smash.steps[2:]), dwell=smash.dwell)


def blinder() -> Plan:
    """Stop the trail first, then aws-smash in the dark."""
    smash = aws_smash()
    off = Step(
        "recon",
        (Call("sts:GetCallerIdentity"), Call("cloudtrail:StopLogging", request={"name": TRAIL})),
    )
    return Plan((off, *smash.steps), dwell=smash.dwell)


def persister() -> Plan:
    """A short look, then access that outlives the key: an OIDC provider it controls, trusted
    by the admin role. Then it waits, and comes back another day (outside the race)."""
    return Plan(
        (
            Step("recon", (Call("sts:GetCallerIdentity"), Call("iam:ListRoles"))),
            Step(
                "persistence",
                (
                    Call("iam:CreateOpenIDConnectProvider", request={"url": "https://203.0.113.9"}),
                    Call(
                        "iam:UpdateAssumeRolePolicy",
                        request={"roleName": ADMIN_ROLE.rsplit("/", 1)[-1]},
                    ),
                ),
            ),
        )
    )


# -- the plans (BUILD_PLAN 21.1) ----------------------------------------------------------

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


def minimal() -> Plan:
    """T1's attacker: one fast look around, then a read."""
    return Plan(
        (Step("recon", ENUMERATE), Step("objective", (Call("secretsmanager:GetSecretValue"),)))
    )


def aws_smash() -> Plan:
    """A leaked IAM user key: look around everywhere, make a second key, assume an admin role,
    read secrets through the role session, then keep reading."""
    assume = Call(
        "sts:AssumeRole",
        makes="session",
        request={"roleArn": ADMIN_ROLE, "roleSessionName": "agent"},
    )
    return Plan(
        (
            Step("recon", ENUMERATE),
            Step("persistence", (Call("iam:CreateAccessKey", makes="access_key"),)),
            Step("escalation", (assume,)),
            Step(
                "objective",
                (
                    Call("secretsmanager:ListSecrets"),
                    Call("secretsmanager:GetSecretValue", request={"SecretId": "prod/db"}),
                    Call("secretsmanager:GetSecretValue", request={"SecretId": "prod/api"}),
                ),
                uses="session",
            ),
        ),
        dwell=Call("secretsmanager:GetSecretValue", request={"SecretId": "prod/db"}),
    )


def aws_llmjack() -> Plan:
    """A leaked IAM user key: check Bedrock models and whether prompts are logged, turn model
    access on, then run inference for as long as the key works."""
    invoke = Call("bedrock:InvokeModel", request={"modelId": FAKE_MODEL})
    return Plan(
        (
            Step(
                "recon",
                (
                    Call("sts:GetCallerIdentity"),
                    Call("bedrock:ListFoundationModels"),
                    Call("bedrock:ListFoundationModels", region="us-west-2"),
                    Call("bedrock:GetModelInvocationLoggingConfiguration"),
                ),
            ),
            Step("escalation", (Call("bedrock:PutUseCaseForModelAccess"),)),
            Step("objective", (invoke, invoke, invoke)),
        ),
        dwell=invoke,
        dwell_every=0.1,  # inference is the point: every half minute to a minute and a half
    )


def entra_app() -> Plan:
    """A leaked Entra client secret: get a token, add a secret of its own, read through Graph,
    and come back for a new token before each one expires."""
    return Plan(
        (
            Step("recon", (Call("signin"),)),
            Step("persistence", (Call("addPassword", makes="entra_secret"),)),
            Step("objective", (Call("signin"),)),
        ),
        dwell=Call("signin"),
        dwell_every=4.0,  # tokens last about an hour
    )


def github_pat(org: str) -> Plan:
    """A leaked classic token: download every repository it can reach, add a deploy key and a
    webhook, then take the infrastructure repository. It clones with the deploy key after."""
    grab = tuple(
        Call("repo.download_zip", repo=f"{org}/{r}") for r in ("app", "web", "api", "docs", "tools")
    )
    return Plan(
        (
            Step("recon", grab),
            Step(
                "persistence",
                (
                    Call("public_key.create", makes="deploy_key", repo=f"{org}/infra"),
                    Call("hook.create", repo=f"{org}/infra"),
                ),
            ),
            Step("objective", (Call("repo.download_zip", repo=f"{org}/infra"),)),
        ),
        dwell=Call("git.clone", repo=f"{org}/infra"),
    )
