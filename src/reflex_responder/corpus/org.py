"""The benign half of a corpus: a month of normal work for dozens of credentials.

The archetypes below were frozen in H1, before any tuning (BUILD_PLAN 18.6). Each includes
innocent behaviour that a detector could mistake for an attack: runner pools that change
address, travel, CLI upgrades, a job moving host, a vendor changing egress, a team trying
Bedrock, secret rotation and a new Entra egress address."""

from __future__ import annotations

import base64
import hashlib
import random
import string
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from reflex_responder.corpus.records import Logs, session_identity, user_identity

NET = "198.51.100."
OFFICE = [NET + "10", NET + "11"]
VPN = [NET + "20", NET + "21"]
HOSTED_POOL = [NET + str(i) for i in range(128, 192)]  # 198.51.100.128/26
FIXED_HOSTS = [NET + str(i) for i in range(30, 100)]
ENTRA_EGRESS = [NET + str(i) for i in range(100, 128)]
HOMES = [NET + str(i) for i in range(192, 240)]
HOTELS = [NET + str(i) for i in range(240, 255)]

REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-2"]
PEOPLE_CALLS = [
    ("ec2", "DescribeInstances"),
    ("ec2", "DescribeSecurityGroups"),
    ("s3", "ListBuckets"),
    ("s3", "GetObject"),
    ("iam", "GetUser"),
    ("iam", "ListRoles"),
    ("logs", "FilterLogEvents"),
    ("cloudwatch", "GetMetricData"),
    ("sts", "GetCallerIdentity"),
    ("lambda", "ListFunctions"),
]
DEPLOY_CALLS = [
    ("sts", "GetCallerIdentity"),
    ("cloudformation", "DescribeStacks"),
    ("cloudformation", "DescribeStackEvents"),
    ("cloudformation", "GetTemplate"),
    ("s3", "PutObject"),
    ("ecr", "GetAuthorizationToken"),
    ("lambda", "UpdateFunctionCode"),
]
JOB_CALLS = [
    ("s3", "PutObject"),
    ("s3", "ListObjectsV2"),
    ("dynamodb", "Scan"),
    ("sts", "GetCallerIdentity"),
]
SAAS_CALLS = [
    ("config", "DescribeConfigRules"),
    ("securityhub", "GetFindings"),
    ("iam", "GetAccountAuthorizationDetails"),
    ("s3", "GetBucketPolicy"),
    ("ec2", "DescribeVpcs"),
]
BEDROCK_CALLS = [
    ("bedrock", "Converse"),
    ("bedrock", "InvokeModel"),
    ("bedrock", "InvokeModelWithResponseStream"),
]
GH_PERSON_ACTIONS = [
    "git.clone",
    "git.push",
    "git.fetch",
    "repo.download_zip",
    "pull_request.create",
    "pull_request.merge",
    "issue_comment.update",
]
GH_BOT_ACTIONS = [
    "git.clone",
    "repo.download_zip",
    "release.create",
    "release.update",
    "workflows.completed_workflow_run",
]


class Pool:
    """Unique addresses drawn at random from one range."""

    def __init__(self, rng: random.Random, addresses: list[str]) -> None:
        self.free = list(addresses)
        rng.shuffle(self.free)

    def take(self) -> str:
        return self.free.pop()


@dataclass
class Cred:
    credential: str
    principal: str
    archetype: str
    source: str
    info: dict[str, Any] = field(default_factory=dict)
    # Ground truth for Heal (generator version 2): what must get a replacement before this
    # credential can go. Short-lived sessions have none. Set without drawing from the RNG, so
    # the log streams stay byte-identical to version 1.
    consumers: list[dict[str, str]] = field(default_factory=list)


@dataclass
class Session:
    key: str
    role: str
    name: str
    issued_at: datetime
    ip: str
    ua: str


@dataclass
class Org:
    rng: random.Random
    logs: Logs
    start: datetime
    days: int
    creds: list[Cred] = field(default_factory=list)
    sessions: list[Session] = field(default_factory=list)
    keys: int = 0

    # -- helpers ----------------------------------------------------------------------------

    def key(self, prefix: str = "AKIA") -> str:
        self.keys += 1
        return f"{prefix}{self.keys:09d}EXAMPLE"  # fake, labelled

    def guid(self) -> str:
        return f"00000000-0000-4000-8000-{self.rng.getrandbits(48):012x}"

    def day(self, d: int) -> datetime:
        return self.start + timedelta(days=d)

    def workday(self, d: int) -> bool:
        return self.day(d).weekday() < 5

    def at(self, d: int, lo: float, hi: float) -> datetime:
        """A random time on day ``d`` between hours ``lo`` and ``hi``."""
        return self.day(d) + timedelta(seconds=self.rng.uniform(lo * 3600, hi * 3600))

    def run(
        self,
        t: datetime,
        identity: dict[str, Any],
        calls: list[tuple[str, str]],
        n: int,
        gap: tuple[float, float],
        ip: str,
        ua: str,
        region: str = "us-east-1",
    ) -> datetime:
        for _ in range(n):
            src, name = self.rng.choice(calls)
            error = "AccessDenied" if self.rng.random() < 0.03 else None
            self.logs.aws(t, identity, src, name, ip, ua, region=region, error=error)
            t += timedelta(seconds=self.rng.uniform(*gap))
        return t

    def add(self, cred: Cred) -> Cred:
        self.creds.append(cred)
        return cred

    # -- archetypes -------------------------------------------------------------------------

    def ci_key(self, n: int, hosts: Pool) -> None:
        key = self.key()
        name = f"ci-deployer-{n}"
        hosted = self.rng.random() < 0.5
        ip = None if hosted else hosts.take()
        ua = (
            "aws-cli/2.22.0 md/command#cloudformation.deploy ci/github-actions"
            if hosted
            else "aws-cli/2.21.3 ci/jenkins"
        )
        who = user_identity(key, name)
        self.add(
            Cred(
                key,
                who["arn"],
                "ci-key-hosted" if hosted else "ci-key",
                "cloudtrail",
                {"identity": who, "ua": ua, "ip": ip},
                [_agent(ua, "GitHub-hosted runners" if hosted else f"Jenkins at {ip}")],
            )
        )
        for d in range(self.days):
            if not self.workday(d) and self.rng.random() > 0.2:
                continue
            for _ in range(self.rng.randint(1, 4)):
                runner = self.rng.choice(HOSTED_POOL) if hosted else str(ip)
                n_calls = self.rng.randint(10, 40)
                self.run(self.at(d, 8, 19), who, DEPLOY_CALLS, n_calls, (0.3, 2.0), runner, ua)

    def oidc_role(self, n: int, hosts: Pool) -> None:
        role = f"gha-deploy-{n}"
        hosted = self.rng.random() < 0.7
        fixed = None if hosted else hosts.take()
        ua = "aws-sdk-js/3.700.0 ci/github-actions"
        for d in range(self.days):
            if not self.workday(d):
                continue
            for _ in range(self.rng.randint(1, 6)):
                runner = self.rng.choice(HOSTED_POOL) if hosted else str(fixed)
                t = self.at(d, 7, 20)
                key = self.key("ASIA")
                name = f"run-{self.keys}"
                self.logs.aws(
                    t,
                    {
                        "type": "WebIdentityUser",
                        "identityProvider": "token.actions.githubusercontent.com",
                        "userName": f"repo:reflex-lab/service-{n}:ref:refs/heads/main",
                    },
                    "sts",
                    "AssumeRoleWithWebIdentity",
                    runner,
                    ua,
                    request={
                        "roleArn": f"arn:aws:iam::111111111111:role/{role}",
                        "roleSessionName": name,
                    },
                    response={"credentials": {"accessKeyId": key, "sessionToken": "[REDACTED]"}},
                )
                who = session_identity(key, role, name)
                self.sessions.append(Session(key, role, name, t, runner, ua))
                self.add(Cred(key, who["arn"], "ci-session", "cloudtrail", {"role": role}))
                end = self.run(
                    t + timedelta(seconds=2),
                    who,
                    DEPLOY_CALLS,
                    self.rng.randint(5, 30),
                    (0.3, 1.5),
                    runner,
                    ua,
                )
                if self.rng.random() < 0.3:  # a call CloudFormation makes on the session's behalf
                    self.logs.aws(
                        end,
                        who,
                        "s3",
                        "GetObject",
                        "cloudformation.amazonaws.com",
                        "cloudformation.amazonaws.com",
                    )

    def person(self, n: int, homes: Pool, hotels: Pool) -> None:
        key = self.key()
        name = f"person-{n}"
        who = user_identity(key, name)
        home = homes.take()
        minor = self.rng.randint(15, 21)
        upgrade = self.rng.randint(5, self.days - 1) if self.rng.random() < 0.5 else None
        trip: tuple[int, int, str] | None = None
        if self.rng.random() < 0.2:
            first = self.rng.randint(3, self.days - 6)
            trip = (first, first + self.rng.randint(2, 5), hotels.take())
        regions = [REGIONS[0], *self.rng.sample(REGIONS[1:], self.rng.randint(0, 2))]
        self.add(
            Cred(
                key,
                who["arn"],
                "person",
                "cloudtrail",
                {"identity": who, "home": home, "bedrock": False},
                [_agent(f"aws-cli/2.{minor}.0 Python/3.12.6 Windows/11 exe/AMD64", "a laptop")],
            )
        )
        for d in range(self.days):
            if self.rng.random() > (0.8 if self.workday(d) else 0.1):
                continue
            if trip and trip[0] <= d <= trip[1]:
                ip = trip[2]
            else:
                ip = self.rng.choices([OFFICE[n % 2], home, VPN[n % 2]], [6, 3, 1])[0]
            v = minor + 1 if upgrade is not None and d >= upgrade else minor
            ua = f"aws-cli/2.{v}.0 Python/3.12.6 Windows/11 exe/AMD64"
            for _ in range(self.rng.randint(1, 3)):
                t = self.at(d, 8, 19)
                for _ in range(self.rng.randint(3, 25)):
                    src, call = self.rng.choice(PEOPLE_CALLS)
                    error = "AccessDenied" if self.rng.random() < 0.05 else None
                    self.logs.aws(
                        t, who, src, call, ip, ua, region=self.rng.choice(regions), error=error
                    )
                    t += timedelta(seconds=min(self.rng.lognormvariate(3.5, 1.0), 900))
            if self.rng.random() < 0.1:  # a script: `aws s3 sync` or a loop over regions
                self.run(
                    self.at(d, 9, 18),
                    who,
                    [("s3", "PutObject"), ("s3", "HeadObject")],
                    self.rng.randint(6, 30),
                    (0.2, 1.0),
                    ip,
                    ua,
                )

    def job(self, n: int, hosts: Pool, moves: bool) -> None:
        key = self.key()
        name = f"job-{n}"
        who = user_identity(key, name)
        host = hosts.take()
        moved_at = self.rng.randint(min(10, self.days - 5), self.days - 5) if moves else None
        new_host = hosts.take() if moves else None
        weekly = self.rng.random() < 0.3
        hour = self.rng.uniform(0, 5)
        ua = f"Boto3/1.35.{self.rng.randint(0, 40)} md/Botocore#1.35.0 ua/2.0 cron/{name}"
        what = f"a scheduled job at {host}" + (f", moving to {new_host}" if moves else "")
        self.add(
            Cred(key, who["arn"], "job", "cloudtrail", {"identity": who, "ip": host},
                 [_agent(ua, what)])
        )  # fmt: skip
        for d in range(self.days):
            if weekly and self.day(d).weekday() != 6:
                continue
            ip = new_host if moved_at is not None and d >= moved_at else host
            t = self.day(d) + timedelta(hours=hour, seconds=self.rng.uniform(0, 300))
            self.run(t, who, JOB_CALLS, self.rng.randint(5, 30), (1.0, 3.0), str(ip), ua)

    def saas(self, n: int, hosts: Pool, changes: bool) -> None:
        key = self.key()
        name = f"vendor-{n}-integration"
        who = user_identity(key, name)
        egress = [hosts.take() for _ in range(self.rng.randint(2, 3))]
        change_at = self.rng.randint(min(10, self.days - 5), self.days - 5) if changes else None
        new_egress = [hosts.take(), hosts.take()] if changes else []
        ua = f"Vendor{n}Scanner/3.{self.rng.randint(0, 9)} (saas; fake)"
        self.add(
            Cred(key, who["arn"], "saas", "cloudtrail", {"identity": who},
                 [_agent(ua, f"vendor {n}'s scanner")])
        )  # fmt: skip
        for d in range(self.days):
            ips = new_egress if change_at is not None and d >= change_at else egress
            for _ in range(self.rng.randint(3, 8)):
                self.run(
                    self.at(d, 0, 24),
                    who,
                    SAAS_CALLS,
                    self.rng.randint(3, 15),
                    (0.5, 2.0),
                    self.rng.choice(ips),
                    ua,
                )

    def bedrock_app(self, n: int, hosts: Pool) -> None:
        key = self.key()
        name = f"assistant-{n}"
        who = user_identity(key, name)
        ip = hosts.take()
        ua = f"Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 app/{name}"
        model = {"modelId": "anthropic.claude-fake-model-v1"}
        self.add(
            Cred(key, who["arn"], "bedrock-app", "cloudtrail", {"identity": who},
                 [_agent(ua, f"the {name} service at {ip}")])
        )  # fmt: skip
        for d in range(self.days):
            t = self.at(d, 6, 9)
            for _ in range(self.rng.randint(10, 60)):
                src, call = self.rng.choice(BEDROCK_CALLS)
                self.logs.aws(t, who, src, call, ip, ua, request=model)
                t += timedelta(seconds=self.rng.uniform(10, 600))

    def new_bedrock_user(self) -> None:
        """A person whose team starts using Bedrock halfway through the month."""
        people = [c for c in self.creds if c.archetype == "person"]
        if not people:
            return
        c = self.rng.choice(people)
        c.info["bedrock"] = True
        c.archetype = "person-new-to-bedrock"
        first = self.rng.randint(min(10, self.days - 5), self.days - 5)
        model = {"modelId": "anthropic.claude-fake-model-v1"}
        ua = "aws-cli/2.22.0 Python/3.12.6 Windows/11 exe/AMD64"
        for d in range(first, self.days):
            if not self.workday(d):
                continue
            t = self.at(d, 9, 17)
            calls = [("bedrock", "ListFoundationModels")] if d == first else []
            calls += [("bedrock", "InvokeModel")] * self.rng.randint(1, 8)
            for src, call in calls:
                self.logs.aws(t, c.info["identity"], src, call, c.info["home"], ua, request=model)
                t += timedelta(seconds=self.rng.uniform(20, 400))

    def entra_app(self, n: int, egress_pool: Pool, rotates: bool, new_egress: bool) -> None:
        app_id = self.guid()
        app_name = f"billing-sync-{n} (fake)"
        egress = [egress_pool.take(), egress_pool.take()]
        keys = [self.guid()]
        rotate_at = self.rng.randint(8, self.days - 3) if rotates else None
        if rotates:
            keys.append(self.guid())
        added_at = self.rng.randint(10, self.days - 3) if new_egress else None
        extra = egress_pool.take() if new_egress else None
        for i, k in enumerate(keys):
            self.add(
                Cred(
                    k,
                    app_id,
                    "entra-app",
                    "entra:signIns",
                    {
                        "app_id": app_id,
                        "app_name": app_name,
                        "egress": egress,
                        "active_from": rotate_at if i else 0,
                        "active_to": rotate_at if (rotates and i == 0) else self.days,
                    },
                    [{"by": "resource", "key": "Microsoft Graph", "what": f"{app_name} workers"}],
                )
            )
        every = self.rng.uniform(0.75, 2.5)
        t = self.start + timedelta(hours=self.rng.uniform(0, 1))
        end = self.start + timedelta(days=self.days)
        while t < end:
            d = (t - self.start).days
            current = keys[1] if rotate_at is not None and d >= rotate_at else keys[0]
            ips = egress + ([str(extra)] if added_at is not None and d >= added_at else [])
            ip = self.rng.choice(ips)
            self.logs.signin(t, app_id, app_name, current, ip)
            if rotate_at is not None and rotate_at <= d < rotate_at + 2 and self.rng.random() < 0.2:
                # a forgotten worker still using the old secret
                self.logs.signin(
                    t + timedelta(seconds=30), app_id, app_name, keys[0], ip, error=7000215
                )
            t += timedelta(hours=every * self.rng.uniform(0.8, 1.2))

    def github_bot(self, n: int, hosts: Pool) -> None:
        token = fake_github_token(self.rng)
        hashed = hashed_token(token)
        actor = f"release-bot-{n}"
        ip = hosts.take()
        ua = f"release-bot/1.{n} (fake)"
        self.add(
            Cred(hashed, actor, "github-bot", "github:audit-log", {"token": token},
                 [_agent(ua, f"{actor} at {ip}")])
        )  # fmt: skip
        for d in range(self.days):
            t = self.at(d, 1, 23)
            for _ in range(self.rng.randint(4, 12)):
                action = self.rng.choice(GH_BOT_ACTIONS)
                self.logs.github(t, hashed, actor, action, ip, ua, f"reflex-lab/app-{n}")
                t += timedelta(seconds=self.rng.uniform(0.5, 1.5))

    def github_person(self, n: int, homes: Pool) -> None:
        token = fake_github_token(self.rng)
        hashed = hashed_token(token)
        actor = f"dev-{n}"
        home = homes.take()
        ua = self.rng.choice(["git/2.47.0", "GitHubDesktop/3.4.9 (fake)", "gh/2.63.0"])
        self.add(
            Cred(hashed, actor, "github-person", "github:audit-log", {"token": token, "ip": home},
                 [_agent(ua, f"{actor}'s machine")])
        )  # fmt: skip
        for d in range(self.days):
            if self.rng.random() > (0.75 if self.workday(d) else 0.05):
                continue
            ip = self.rng.choice([OFFICE[n % 2], home])
            t = self.at(d, 8, 19)
            for _ in range(self.rng.randint(2, 20)):
                repo = f"reflex-lab/service-{self.rng.randint(1, 6)}"
                self.logs.github(t, hashed, actor, self.rng.choice(GH_PERSON_ACTIONS), ip, ua, repo)
                t += timedelta(seconds=self.rng.uniform(20, 1500))


def _agent(ua: str, what: str) -> dict[str, str]:
    """A consumer label grouped by user agent. The scorer compares agent families."""
    return {"by": "agent", "agent": ua, "what": what}


def fake_github_token(rng: random.Random) -> str:
    """Shaped like a classic token so scanners classify it; random, so it can't work."""
    return "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36))


def hashed_token(token: str) -> str:
    return base64.b64encode(hashlib.sha256(token.encode()).digest()).decode()


def build(rng: random.Random, logs: Logs, start: datetime, days: int) -> Org:
    org = Org(rng, logs, start, days)
    hosts = Pool(rng, FIXED_HOSTS)
    homes = Pool(rng, HOMES)
    hotels = Pool(rng, HOTELS)
    egress = Pool(rng, ENTRA_EGRESS)
    for i in range(rng.randint(3, 6)):
        org.ci_key(i, hosts)
    for i in range(rng.randint(2, 4)):
        org.oidc_role(i, hosts)
    for i in range(rng.randint(10, 25)):
        org.person(i, homes, hotels)
    jobs = rng.randint(4, 8)
    for i in range(jobs):
        org.job(i, hosts, moves=i == 0)
    vendors = rng.randint(3, 8)
    for i in range(vendors):
        org.saas(i, hosts, changes=i == 0)
    for i in range(rng.randint(2, 4)):
        org.bedrock_app(i, hosts)
    org.new_bedrock_user()
    for i in range(rng.randint(4, 10)):
        org.entra_app(i, egress, rotates=rng.random() < 0.5, new_egress=i == 0)
    for i in range(rng.randint(2, 4)):
        org.github_bot(i, hosts)
    for i in range(rng.randint(5, 15)):
        org.github_person(i, homes)
    return org
