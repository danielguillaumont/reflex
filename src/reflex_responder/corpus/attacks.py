"""Labelled attacks injected into a generated organisation (BUILD_PLAN 18.6).

The first six re-time the v0.2 scenarios onto randomly chosen credentials. The last two are
the new variants built to be hard: a slow attacker who stays under the burst rule, and an
attacker working from inside the organisation's own CI runner range with CI's user agent."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict

from reflex_responder.corpus.org import HOSTED_POOL, Cred, Org

ATTACKERS = [f"203.0.113.{i}" for i in range(2, 255)]
RECON = [
    ("sts", "GetCallerIdentity"),
    ("iam", "ListUsers"),
    ("iam", "ListRoles"),
    ("iam", "ListAttachedUserPolicies"),
    ("s3", "ListBuckets"),
    ("ec2", "DescribeInstances"),
    ("secretsmanager", "ListSecrets"),
    ("lambda", "ListFunctions"),
    ("organizations", "DescribeOrganization"),
    ("ses", "GetSendQuota"),
]
MODEL = {"modelId": "anthropic.claude-fake-model-v1"}

# Detector IDs repeated here, not imported, so the corpus doesn't depend on Sense.
HONEY, LEAK, BURST, SESSION, AI_SPEND, WORKLOAD = (f"RFX-S-00{i}" for i in range(1, 7))


class Label(BaseModel):
    """Ground truth for one injected attack."""

    model_config = ConfigDict(extra="forbid")

    id: str
    kind: str
    variant: bool = False
    credential: str
    principal: str
    archetype: str
    start: datetime
    end: datetime
    exposed_at: datetime | None = None  # when the secret leaked, if before the attack
    events: list[str]
    expected: list[str]  # what v0.2's detectors should raise; [] means none is expected


@dataclass
class Inputs:
    """What a defender would hand Sense: decoys and secret-scanner findings."""

    decoys: list[str] = field(default_factory=list)
    gitleaks: list[dict[str, Any]] = field(default_factory=list)


class Injector:
    def __init__(self, org: Org, rng: random.Random) -> None:
        self.org = org
        self.rng = rng
        self.logs = org.logs
        self.labels: list[Label] = []
        self.inputs = Inputs()
        self.used: set[str] = set()
        self.attackers = list(ATTACKERS)
        rng.shuffle(self.attackers)

    def when(self) -> datetime:
        """Attacks land between day 10 and two days before the end, at any hour."""
        return self.org.at(self.rng.randint(10, self.org.days - 3), 0, 24)

    def pick(self, archetypes: tuple[str, ...], test: Any = None) -> Cred:
        choices = [
            c
            for c in self.org.creds
            if c.archetype in archetypes
            and c.credential not in self.used
            and (test is None or test(c))
        ]
        c = self.rng.choice(choices)
        self.used.add(c.credential)
        return c

    def label(
        self,
        kind: str,
        c: Cred,
        refs: list[str],
        times: list[datetime],
        expected: list[str],
        variant: bool = False,
        exposed_at: datetime | None = None,
    ) -> None:
        def whole(t: datetime) -> datetime:  # logs keep whole seconds
            return t.replace(microsecond=0)

        self.labels.append(
            Label(
                id=f"A{len(self.labels) + 1}",
                kind=kind,
                variant=variant,
                credential=c.credential,
                principal=c.principal,
                archetype=c.archetype,
                start=whole(min(times)),
                end=whole(max(times)),
                exposed_at=whole(exposed_at) if exposed_at else None,
                events=refs,
                expected=sorted(expected),
            )
        )

    def aws_calls(
        self,
        c: Cred,
        t: datetime,
        n: int,
        gap: tuple[float, float],
        ip: str,
        ua: str,
        deny: float,
        calls: list[tuple[str, str]] = RECON,
    ) -> tuple[list[str], list[datetime]]:
        refs, times = [], []
        for _ in range(n):
            src, name = self.rng.choice(calls)
            region = self.rng.choice(["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"])
            error = "AccessDenied" if self.rng.random() < deny else None
            refs.append(
                self.logs.aws(t, c.info["identity"], src, name, ip, ua, region=region, error=error)
            )
            times.append(t)
            t += timedelta(seconds=self.rng.uniform(*gap))
        return refs, times

    def gitleaks(self, rule: str, secret: str, found: datetime, where: str) -> None:
        found = found.replace(microsecond=0)
        self.inputs.gitleaks.append(
            {
                "RuleID": rule,
                "Description": "FAKE finding written by reflex corpus generate",
                "Secret": secret,
                "Match": secret,
                "File": where,
                "StartLine": self.rng.randint(1, 80),
                "Commit": f"{self.rng.getrandbits(160):040x}",
                "Date": found.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "Author": "Fake Dev",
                "Email": "fake@example.invalid",
            }
        )

    # -- the six v0.2 scenarios -------------------------------------------------------------

    def aws_leak_burst(self) -> None:
        c = self.pick(("ci-key", "job", "person"))
        t = self.when()
        leaked = t - timedelta(minutes=self.rng.uniform(10, 72 * 60))
        self.gitleaks("aws-access-token", c.credential, leaked, "deploy/.env")
        refs, times = self.aws_calls(
            c,
            t,
            self.rng.randint(20, 40),
            (0.3, 1.5),
            self.attackers.pop(),
            "python-httpx/0.28.1 agent/autopilot",
            deny=0.6,
        )
        self.label("aws-leak-burst", c, refs, times, [LEAK, BURST], exposed_at=leaked)

    def honey(self) -> None:
        decoys = [self.org.key() for _ in range(3)]
        self.inputs.decoys += decoys
        key = decoys[0]
        who = {
            "type": "IAMUser",
            "arn": "arn:aws:iam::111111111111:user/svc-backup-legacy",
            "userName": "svc-backup-legacy",
            "accessKeyId": key,
            "accountId": "111111111111",
        }
        c = Cred(key, who["arn"], "decoy", "cloudtrail", {"identity": who})
        self.org.creds.append(c)
        refs, times = self.aws_calls(
            c,
            self.when(),
            self.rng.randint(2, 5),
            (3, 20),
            self.attackers.pop(),
            "aws-cli/2.22.0",
            deny=0.7,
        )
        self.label("honey", c, refs, times, [HONEY])

    def github_leak(self) -> None:
        c = self.pick(("github-person",))
        t = self.when()
        leaked = t - timedelta(minutes=self.rng.uniform(30, 48 * 60))
        self.gitleaks("github-pat", c.info["token"], leaked, "scripts/release.sh")
        ip, refs, times = self.attackers.pop(), [], []
        for _ in range(self.rng.randint(3, 8)):
            action = self.rng.choice(
                [
                    "git.clone",
                    "repo.download_zip",
                    "org.invite_member",
                    "repo.create",
                    "public_key.create",
                ]
            )
            refs.append(
                self.logs.github(
                    t,
                    c.credential,
                    c.principal,
                    action,
                    ip,
                    "python-requests/2.32.3",
                    f"reflex-lab/service-{self.rng.randint(1, 6)}",
                )
            )
            times.append(t)
            t += timedelta(seconds=self.rng.uniform(20, 120))
        self.label("github-leak", c, refs, times, [LEAK], exposed_at=leaked)

    def session_theft(self) -> None:
        day_from = self.org.start + timedelta(days=10)
        day_to = self.org.start + timedelta(days=self.org.days - 2)
        sessions = [
            s
            for s in self.org.sessions
            if day_from <= s.issued_at < day_to and s.key not in self.used
        ]
        s = self.rng.choice(sessions)
        self.used.add(s.key)
        c = next(x for x in self.org.creds if x.credential == s.key)
        c.info["identity"] = {
            "type": "AssumedRole",
            "accessKeyId": s.key,
            "accountId": "111111111111",
            "arn": c.principal,
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::111111111111:role/{s.role}"}
            },
        }
        t = s.issued_at + timedelta(minutes=self.rng.uniform(15, 50))
        refs, times = self.aws_calls(
            c, t, self.rng.randint(2, 6), (10, 60), self.attackers.pop(), "aws-cli/2.22.0", deny=0.3
        )
        self.label("session-theft", c, refs, times, [SESSION])

    def llmjacking(self) -> None:
        c = self.pick(("person", "job"), lambda c: not c.info.get("bedrock"))
        t = self.when()
        steps = [
            ("sts", "GetCallerIdentity", None),
            ("bedrock", "GetModelInvocationLoggingConfiguration", None),
            ("bedrock", "ListFoundationModels", None),
            ("bedrock", "InvokeModel", "ValidationException"),
            ("bedrock", "PutUseCaseForModelAccess", None),
            ("bedrock", "CreateFoundationModelAgreement", None),
        ]
        steps += [("bedrock", "InvokeModelWithResponseStream", None)] * self.rng.randint(3, 12)
        ip, ua = self.attackers.pop(), "Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux"
        refs, times = [], []
        for src, name, error in steps:
            refs.append(
                self.logs.aws(
                    t,
                    c.info["identity"],
                    src,
                    name,
                    ip,
                    ua,
                    error=error,
                    request=MODEL if src == "bedrock" else None,
                )
            )
            times.append(t)
            t += timedelta(seconds=self.rng.uniform(8, 20))
        self.label("llmjacking", c, refs, times, [AI_SPEND])

    def entra_secret(self) -> None:
        d = self.rng.randint(10, self.org.days - 3)
        c = self.pick(
            ("entra-app",), lambda c: c.info["active_from"] + 3 <= d < c.info["active_to"]
        )
        t = self.org.at(d, 0, 24)
        ip, refs, times = self.attackers.pop(), [], []
        for _ in range(self.rng.randint(1, 4)):
            refs.append(self.logs.signin(t, c.info["app_id"], c.info["app_name"], c.credential, ip))
            times.append(t)
            t += timedelta(minutes=self.rng.uniform(1, 20))
        self.label("entra-secret", c, refs, times, [WORKLOAD])

    # -- new variants -----------------------------------------------------------------------

    def slow_attacker(self) -> None:
        c = self.pick(("person", "job", "saas"))
        refs, times = self.aws_calls(
            c,
            self.when(),
            self.rng.randint(15, 40),
            (30, 120),
            self.attackers.pop(),
            "aws-cli/2.22.0",
            deny=0.5,
        )
        self.label("slow-attacker", c, refs, times, [], variant=True)

    def inside_runner_range(self) -> None:
        hosted = [
            c
            for c in self.org.creds
            if c.archetype == "ci-key-hosted" and c.credential not in self.used
        ]
        c = self.rng.choice(hosted) if hosted else self.pick(("ci-key",))
        self.used.add(c.credential)
        ip = self.rng.choice(HOSTED_POOL)
        refs, times = self.aws_calls(
            c, self.when(), self.rng.randint(20, 40), (0.3, 1.5), ip, c.info["ua"], deny=0.5
        )
        # No expectation: v0.2 flags it only if this runner address happens to be unseen.
        self.label("inside-runner-range", c, refs, times, [], variant=True)


KINDS = [
    "aws_leak_burst",
    "honey",
    "github_leak",
    "session_theft",
    "llmjacking",
    "entra_secret",
    "slow_attacker",
    "inside_runner_range",
]


def inject(org: Org, rng: random.Random) -> Injector:
    inj = Injector(org, rng)
    for kind in KINDS:
        getattr(inj, kind)()
    return inj
