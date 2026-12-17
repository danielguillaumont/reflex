"""What each credential normally does (BUILD_PLAN 17.1, goal 2).

A baseline holds derived values only: networks, user agents, services and regions seen for a
credential, with counts and first and last times. Never a secret.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Event

BASELINE_FILE = "baseline.json"


def service(e: Event) -> str:
    """The service an event belongs to: "iam" for CloudTrail, "repo" for GitHub "repo.access"."""
    if e.source == "cloudtrail":
        return e.action.split(":", 1)[0]
    name = e.action.split(":", 1)[-1]
    return name.split(".", 1)[0]


class CredentialBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: str
    principal: str | None = None
    source: str
    first_seen: datetime
    last_seen: datetime
    events: int = 0
    networks: list[str] = Field(default_factory=list)
    agents: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)
    days: list[date] = Field(default_factory=list, description="UTC days it was used")
    explored: list[str] = Field(
        default_factory=list,
        description="v2.0: AWS discovery actions it called, and GitHub repositories it read",
    )
    young: list[str] = Field(
        default_factory=list,
        description="v3.0: networks and user agents first seen within the baseline's maturity, "
        "learned but not yet trusted",
    )

    def knows_network(self, ip: str | None) -> bool:
        return ip is None or ip in self.networks

    def knows_agent(self, agent: str | None) -> bool:
        return agent is None or agent in self.agents


def role_of(principal: str | None) -> str | None:
    """``arn:aws:sts::A:assumed-role/ROLE/`` for an assumed-role ARN, else None."""
    if not principal or ":assumed-role/" not in principal:
        return None
    head, rest = principal.split(":assumed-role/", 1)
    return f"{head}:assumed-role/{rest.split('/', 1)[0]}/"


class Baseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    until: datetime | None = Field(None, description="Events before this time were learned")
    credentials: dict[str, CredentialBaseline] = Field(default_factory=dict)
    # v9.0: each role's web identity subjects (RFX-S-021), by role ARN.
    subjects: dict[str, list[str]] = Field(default_factory=dict)

    def get(self, credential: str | None) -> CredentialBaseline | None:
        return self.credentials.get(credential) if credential else None

    def role_sessions(self, principal: str | None) -> CredentialBaseline | None:
        """Every earlier session of the role behind ``principal`` (an assumed-role ARN), merged
        into one: where and how that role's sessions have been used. None for anything else, or
        a role with no history."""
        role = role_of(principal)
        if role is None:
            return None
        mine = [cb for cb in self.credentials.values() if role_of(cb.principal) == role]
        if not mine:
            return None
        return CredentialBaseline(
            credential=role,
            principal=role,
            source=mine[0].source,
            first_seen=min(cb.first_seen for cb in mine),
            last_seen=max(cb.last_seen for cb in mine),
            events=sum(cb.events for cb in mine),
            networks=sorted({n for cb in mine for n in cb.networks}),
            agents=sorted({a for cb in mine for a in cb.agents}),
            services=sorted({s for cb in mine for s in cb.services}),
            regions=sorted({r for cb in mine for r in cb.regions}),
            days=sorted({d for cb in mine for d in cb.days}),
            explored=sorted({x for cb in mine for x in cb.explored}),
        )

    def merge(self, other: Baseline) -> Baseline:
        """Union of two baselines: sets are joined, counts added, times widened."""
        out = Baseline(until=max((t for t in (self.until, other.until) if t), default=None))
        for role in {*self.subjects, *other.subjects}:
            out.subjects[role] = sorted(
                {*self.subjects.get(role, []), *other.subjects.get(role, [])}
            )
        for cb in [*self.credentials.values(), *other.credentials.values()]:
            have = out.credentials.get(cb.credential)
            if have is None:
                out.credentials[cb.credential] = cb.model_copy(deep=True)
                continue
            have.principal = have.principal or cb.principal
            have.first_seen = min(have.first_seen, cb.first_seen)
            have.last_seen = max(have.last_seen, cb.last_seen)
            have.events += cb.events
            for name in ("networks", "agents", "services", "regions", "days", "explored"):
                setattr(have, name, sorted({*getattr(have, name), *getattr(cb, name)}))
            # Young only while neither baseline knows it.
            have.young = sorted({*have.young, *cb.young} - {*have.networks, *have.agents})
        return out

    def save(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / BASELINE_FILE
        path.write_text(self.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path) -> Baseline:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))


def build(
    events: list[Event], *, until: datetime | None, maturity: timedelta | None = None
) -> Baseline:
    """Learn from every event with a credential. Reflex's own calls are never learned.

    ``maturity`` (v3.0): a network or user agent first seen in the last ``maturity`` before
    ``until`` is learned as young, not known, so a sleeper who used a stolen key quietly for a
    day or two before the attack doesn't make its own network familiar. One that waits longer
    than ``maturity`` is learned as usual: a limit, published with the race."""
    mature = until - maturity if until is not None and maturity else None
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.credential_id and not e.responder:
            groups[e.credential_id].append(e)
    out = Baseline(until=until)
    for cred, evs in sorted(groups.items()):
        out.credentials[cred] = CredentialBaseline(
            credential=cred,
            principal=next((e.principal for e in evs if e.principal), None),
            source=evs[0].source,
            first_seen=min(e.time for e in evs),
            last_seen=max(e.time for e in evs),
            events=len(evs),
            **_learned(evs, mature),
            services=sorted({service(e) for e in evs}),
            regions=sorted({e.region for e in evs if e.region}),
            days=sorted({e.time.date() for e in evs}),
            explored=sorted({x for e in evs if (x := explores(e)) is not None}),
        )
    return out


def family(agent: str) -> str:
    """A user agent without its version numbers (as ``detectors.agent_family``)."""
    return " ".join(part.split("/", 1)[0] for part in agent.split())


def _learned(events: list[Event], mature: datetime | None) -> dict[str, list[str]]:
    """Networks and agents a credential is known by. With maturity, one first seen lately is
    trusted only when it came with a tool the credential used before then: a laptop on a new
    network runs the same tools, a sleeper brings its own. The rest is young."""
    nets = {e.ip for e in events if e.ip}
    agents = {e.user_agent for e in events if e.user_agent}
    old = [e for e in events if mature is not None and e.time < mature]
    if mature is None or not old:
        # No mature history to vouch with (off, or a credential made lately, like a rotated
        # secret): learned as before v3.0.
        return {"networks": sorted(nets), "agents": sorted(agents), "young": []}
    # Entra sign-ins carry no user agent: "none" is a tool of its own, so there maturity
    # changes nothing (a limit, in docs/detectors.md).
    families = {family(e.user_agent or "") for e in old}
    vouched = [e for e in events if e.time < mature or family(e.user_agent or "") in families]
    trusted_nets = {e.ip for e in vouched if e.ip}
    trusted_agents = {e.user_agent for e in vouched if e.user_agent}
    return {
        "networks": sorted(trusted_nets),
        "agents": sorted(trusted_agents),
        "young": sorted((nets - trusted_nets) | (agents - trusted_agents)),
    }


# Discovery: what an attacker calls first to learn an account, from public incident write-ups
# (docs/landscape.md) and Stratus Red Team's discovery techniques. Read-only by nature, so
# also common in normal work: RFX-S-008 counts only the ones a credential never called before.
AWS_DISCOVERY = frozenset(
    {
        "sts:GetCallerIdentity",
        "iam:GetAccountAuthorizationDetails",
        "iam:GetAccountSummary",
        "iam:ListAccessKeys",
        "iam:ListAttachedGroupPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:ListAttachedUserPolicies",
        "iam:ListGroups",
        "iam:ListGroupsForUser",
        "iam:ListPolicies",
        "iam:ListRolePolicies",
        "iam:ListRoles",
        "iam:ListUserPolicies",
        "iam:ListUsers",
        "organizations:DescribeOrganization",
        "organizations:ListAccounts",
        "s3:ListBuckets",
        "ec2:DescribeInstances",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "secretsmanager:ListSecrets",
        "ssm:DescribeParameters",
        "lambda:ListFunctions",
        "rds:DescribeDBInstances",
        "dynamodb:ListTables",
        "kms:ListKeys",
        "ecr:DescribeRepositories",
        "cloudtrail:DescribeTrails",
        "guardduty:ListDetectors",
        "bedrock:ListFoundationModels",
        "sns:ListTopics",
        "sqs:ListQueues",
        "ses:GetSendQuota",
    }
)
GITHUB_READS = frozenset({"repo.download_zip", "git.clone", "git.fetch"})


def explores(e: Event) -> str | None:
    """The discovery this event is, if any: an AWS discovery action, or ``repo:<name>`` for a
    GitHub repository read."""
    if e.source == "cloudtrail" and e.action in AWS_DISCOVERY and e.result.value == "success":
        return e.action
    if e.source.startswith("github") and e.action.split(":", 1)[-1] in GITHUB_READS and e.target:
        return f"repo:{e.target}"
    return None
