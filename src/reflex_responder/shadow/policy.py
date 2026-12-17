"""The Reflex policy file (BUILD_PLAN 18.3): which alerts would lead to which containment
action, and the guards around it. v0.3 accepts only ``mode: shadow``."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, date, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from reflex_responder.catalogs import containment_actions
from reflex_responder.models import Severity
from reflex_responder.sense.alerts import RANK
from reflex_responder.sense.networks import KnownNetworks, KnownRange
from reflex_responder.sense.signals import Signal

PROVIDERS = ("aws", "entra", "github")
# Which providers each detector can raise alerts for.
DETECTOR_PROVIDERS: dict[str, tuple[str, ...]] = {
    "RFX-S-001": ("aws", "entra", "github"),
    "RFX-S-002": ("aws", "github"),
    "RFX-S-003": ("aws", "entra", "github"),
    "RFX-S-004": ("aws",),
    "RFX-S-005": ("aws",),
    "RFX-S-006": ("entra",),
    "RFX-S-007": ("aws", "github"),
    "RFX-S-008": ("aws", "github"),
    "RFX-S-009": ("aws", "entra", "github"),
    "RFX-S-010": ("aws", "github"),
    "RFX-S-011": ("aws", "entra", "github"),
    "RFX-S-012": ("aws", "entra", "github"),
    "RFX-S-017": ("aws", "entra"),  # v7.0; what neither can contain raises a signal no rule acts on
    "RFX-S-018": ("aws",),
    "RFX-S-019": ("entra",),  # v8.0: a person, not a credential; only a person can act
    "RFX-S-020": ("entra", "github"),
    "RFX-S-021": ("aws",),  # v9.0: a role's session; the trust behind it needs a person
    "RFX-S-022": ("aws",),
}
MAX_RATIFY = timedelta(hours=24)


class PolicyError(ValueError):
    """A policy file Reflex refuses. ``problems`` are one line each, with the file line."""

    def __init__(self, path: Path, problems: list[str]) -> None:
        self.problems = problems
        super().__init__(f"{path.name} isn't a valid policy:\n" + "\n".join(problems))


def provider_of(source: str) -> str:
    if source == "cloudtrail":
        return "aws"
    return source.split(":", 1)[0].split("-", 1)[0]  # entra:signIns, github:audit-log


def credential_kind(credential: str, source: str) -> str:
    """What an action can act on: matches ``applies_to`` in the action catalog."""
    provider = provider_of(source)
    if credential.startswith("person:"):  # v8.0: a phished person
        return "person"
    if provider == "aws":
        return "session" if credential.startswith("ASIA") else "access-key"
    return {"entra": "app-secret", "github": "token"}.get(provider, "unknown")


def _duration(value: Any) -> timedelta:
    units = {"d": "days", "h": "hours", "m": "minutes"}
    text = str(value)
    if len(text) < 2 or text[-1] not in units or not text[:-1].isdigit():
        raise ValueError("use a number and a unit, such as 15m, 1h or 1d")
    return timedelta(**{units[text[-1]]: int(text[:-1])})


def _detector(value: str) -> str:
    if value not in DETECTOR_PROVIDERS:
        raise ValueError(
            f"unknown detector {value!r}; known: {', '.join(sorted(DETECTOR_PROVIDERS))}"
        )
    return value


class Caps(BaseModel):
    model_config = ConfigDict(extra="forbid")

    per_hour: PositiveInt = 3
    per_day: PositiveInt = 10
    # v3.0: "severity" tries critical alerts first; "time" (the default before v3.0) goes in
    # order of arrival, which lets decoy alerts use up the caps first.
    order: Literal["time", "severity"] = "time"
    # v3.0: actions an hour (and a day) that only a critical alert may use.
    reserve_critical: NonNegativeInt = 0
    # v5.0: actions an hour that only outbreak mode may use, on credentials on the declared
    # exposure list. 0, the default, is off: outbreak mode then queues but never acts.
    outbreak: NonNegativeInt = 0

    @model_validator(mode="after")
    def _order(self) -> Caps:
        if self.per_day < self.per_hour:
            raise ValueError("per_day can't be lower than per_hour")
        if self.reserve_critical >= self.per_hour:
            raise ValueError("reserve_critical must be lower than per_hour")
        return self

    def used(self, acted: list[datetime], t: datetime, span: timedelta) -> int:
        """Actions already counted against a cap for a decision at ``t``. Decisions don't come
        in event order (logs arrive late, and some sources later than others), so with
        ``order: severity`` (v3.0) an action on either side of ``t`` counts: decoys whose
        events came first can't each find an emptier hour than the one they share."""
        if self.order == "severity":
            return sum(1 for x in acted if abs(x - t) < span)
        return sum(1 for x in acted if t - span < x <= t)

    def limits(self, critical: bool) -> tuple[int, int]:
        """The hourly and daily caps for an alert of this severity."""
        keep = 0 if critical else self.reserve_critical
        return self.per_hour - keep, self.per_day - keep


class Never(BaseModel):
    model_config = ConfigDict(extra="forbid")

    principals: list[str] = Field(default_factory=list)  # glob patterns
    credentials: list[str] = Field(default_factory=list)

    def matches(self, credential: str, principal: str | None) -> bool:
        return credential in self.credentials or any(
            fnmatchcase(principal or "", p) for p in self.principals
        )


class Network(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    cidrs: list[str] = Field(min_length=1)
    principals: list[str] = Field(default_factory=lambda: ["*"])

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        for v in values:
            try:
                net = ipaddress.ip_network(v, strict=True)
            except ValueError:
                raise ValueError(
                    f"{v!r} isn't a network in CIDR form, such as 198.51.100.0/24"
                ) from None
            if net.prefixlen == 0:
                raise ValueError(f"{v!r} covers every address, which would hide every burst")
        return values

    def known_range(self) -> KnownRange:
        return KnownRange(
            name=self.name,
            networks=tuple(ipaddress.ip_network(c) for c in self.cidrs),
            principals=tuple(self.principals),
        )


class When(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detectors: list[str] = Field(min_length=1)
    min_severity: Severity | None = None
    provider: str | None = None

    @field_validator("detectors")
    @classmethod
    def _detectors(cls, values: list[str]) -> list[str]:
        return [_detector(v) for v in values]

    @field_validator("provider")
    @classmethod
    def _provider(cls, value: str | None) -> str | None:
        if value is not None and value not in PROVIDERS:
            raise ValueError(f"provider must be one of {', '.join(PROVIDERS)}")
        return value


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    when: When
    do: str
    # v2.0: this rule's own ratify window, for signals that leave no time to wait (a key
    # reported exposed in public). Default: the policy's.
    ratify_window: timedelta | None = None

    @field_validator("ratify_window", mode="before")
    @classmethod
    def _rule_window(cls, value: Any) -> timedelta | None:
        if value is None or isinstance(value, timedelta):
            return value
        window = _duration(value)
        if window > MAX_RATIFY:
            raise ValueError("can't be longer than 24h")
        return window

    @field_validator("do")
    @classmethod
    def _action(cls, value: str) -> str:
        actions = containment_actions()
        if value not in actions:
            raise ValueError(f"unknown action {value!r}; known: {', '.join(sorted(actions))}")
        return value

    @model_validator(mode="after")
    def _provider_fits(self) -> Rule:
        action = containment_actions()[self.do]
        providers = (
            {self.when.provider}
            if self.when.provider
            else {p for d in self.when.detectors for p in DETECTOR_PROVIDERS[d]}
        )
        wrong = sorted(providers - {action.provider})
        if wrong:
            raise ValueError(
                f"{self.do} only works on {action.provider}, but these detectors can also fire "
                f"for {', '.join(wrong)}; add 'provider: {action.provider}' under 'when'"
            )
        return self

    def matches(self, signal: Signal) -> bool:
        action = containment_actions()[self.do]
        if signal.detector not in self.when.detectors:
            return False
        if provider_of(signal.source) != action.provider:
            return False
        if credential_kind(signal.credential, signal.source) not in action.applies_to:
            return False
        floor = self.when.min_severity
        return floor is None or RANK[signal.severity] >= RANK[floor]


class Suppression(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detector: str
    principal: str | None = None  # glob pattern
    credential: str | None = None
    until: date
    reason: str

    @field_validator("detector")
    @classmethod
    def _det(cls, value: str) -> str:
        return _detector(value)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("a suppression needs a reason someone else can check")
        return value

    @field_validator("until")
    @classmethod
    def _not_expired(cls, value: date, info: ValidationInfo) -> date:
        today = (info.context or {}).get("today") or datetime.now(UTC).date()
        if value < today:
            raise ValueError(f"expired on {value.isoformat()}; remove it or set a new date")
        return value

    @model_validator(mode="after")
    def _scoped(self) -> Suppression:
        if not self.principal and not self.credential:
            raise ValueError(
                "name a principal or a credential: a suppression can't silence a whole detector"
            )
        return self

    def matches(self, signal: Signal) -> bool:
        if signal.detector != self.detector or signal.time.date() > self.until:
            return False
        if self.credential and signal.credential != self.credential:
            return False
        return not self.principal or fnmatchcase(signal.principal or "", self.principal)


MODES = ("shadow", "react")
# Reflex's own AWS roles (docs/permissions.md). A react policy must never contain them.
OWN_ROLES = ("ReflexReadOnly", "ReflexContain")
AWS_ACCOUNT = re.compile(r"^\d{12}$")
TENANT_ID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


class Scope(BaseModel):
    """Where a react policy may act. Reflex refuses to act anywhere else."""

    model_config = ConfigDict(extra="forbid")

    aws_accounts: list[str] = Field(default_factory=list)
    entra_tenants: list[str] = Field(default_factory=list)

    @field_validator("aws_accounts", mode="before")
    @classmethod
    def _accounts(cls, values: Any) -> Any:
        for v in values if isinstance(values, list) else []:
            if not isinstance(v, str) or not AWS_ACCOUNT.match(v):
                raise ValueError(f"{v!r} isn't a 12-digit AWS account ID; quote it in YAML")
        return values

    @field_validator("entra_tenants")
    @classmethod
    def _tenants(cls, values: list[str]) -> list[str]:
        for v in values:
            if not TENANT_ID.match(v):
                raise ValueError(f"{v!r} isn't an Entra tenant ID (a GUID)")
        return [v.lower() for v in values]

    def covers(self, provider: str, where: str | None) -> bool:
        if where is None:
            return False
        if provider == "aws":
            return where in self.aws_accounts
        if provider == "entra":
            return where.lower() in self.entra_tenants
        return False


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int
    mode: str
    scope: Scope | None = None
    ratify_window: timedelta = timedelta(minutes=15)
    # Lineage (v2.0): acting on a credential also acts on what it made during the incident.
    follow_children: bool = False
    caps: Caps = Field(default_factory=Caps)
    never: Never = Field(default_factory=Never)
    networks: list[Network] = Field(default_factory=list)
    policies: list[Rule] = Field(default_factory=list)
    suppress: list[Suppression] = Field(default_factory=list)

    @field_validator("version")
    @classmethod
    def _version(cls, value: int) -> int:
        if value != 1:
            raise ValueError("only version 1 exists")
        return value

    @field_validator("mode")
    @classmethod
    def _mode(cls, value: str) -> str:
        if value not in MODES:
            raise ValueError("mode must be shadow (record what Reflex would do) or react (do it)")
        return value

    @field_validator("ratify_window", mode="before")
    @classmethod
    def _window(cls, value: Any) -> timedelta:
        if isinstance(value, timedelta):
            return value
        window = _duration(value)
        if window > MAX_RATIFY:
            raise ValueError("can't be longer than 24h")
        return window

    @model_validator(mode="after")
    def _react_needs_rails(self) -> Policy:
        if self.mode != "react":
            return self
        if self.scope is None or not (self.scope.aws_accounts or self.scope.entra_tenants):
            raise ValueError(
                "mode react needs a scope: list the aws_accounts and entra_tenants Reflex may "
                "act in"
            )
        for account in self.scope.aws_accounts:
            for role in OWN_ROLES:
                arn = f"arn:aws:iam::{account}:role/{role}"
                if not self.never.matches("", arn):
                    raise ValueError(
                        f"mode react: never.principals must cover Reflex's own role {arn}, "
                        "for example with 'arn:aws:iam::*:role/Reflex*'"
                    )
        return self

    @property
    def acts(self) -> bool:
        return self.mode == "react"

    @model_validator(mode="after")
    def _unique(self) -> Policy:
        for label, names in (
            ("policy", [p.name for p in self.policies]),
            ("network", [n.name for n in self.networks]),
        ):
            dupes = sorted({n for n in names if names.count(n) > 1})
            if dupes:
                raise ValueError(f"{label} names must be unique: {', '.join(dupes)}")
        return self

    def known_networks(self) -> KnownNetworks:
        return KnownNetworks(tuple(n.known_range() for n in self.networks))

    def suppression_for(self, signal: Signal) -> Suppression | None:
        return next((s for s in self.suppress if s.matches(signal)), None)

    def rule_for(self, signal: Signal) -> Rule | None:
        return next((r for r in self.policies if r.matches(signal)), None)


def split_suppressed(
    signals: list[Signal], policy: Policy | None
) -> tuple[list[Signal], list[Signal]]:
    """Signals a policy's suppressions don't cover, and those they do."""
    if policy is None:
        return signals, []
    kept = [s for s in signals if policy.suppression_for(s) is None]
    return kept, [s for s in signals if policy.suppression_for(s) is not None]


DEFAULT_PACK = "default.yaml"


def default_path() -> Path:
    from importlib.resources import as_file, files

    with as_file(files(__package__).joinpath(DEFAULT_PACK)) as path:
        return Path(path)


# -- Loading, with errors that point at the line ----------------------------------------------


def load(path: Path, *, today: date | None = None) -> Policy:
    text = path.read_text(encoding="utf-8")
    try:
        root = yaml.compose(text)
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"line {mark.line + 1}: " if mark is not None else ""
        raise PolicyError(path, [f"{where}this isn't valid YAML"]) from None
    if not isinstance(data, dict):
        raise PolicyError(
            path, ["line 1: a policy file is a mapping with version, mode and policies"]
        )
    try:
        return Policy.model_validate(data, context={"today": today})
    except ValidationError as exc:
        raise PolicyError(path, [_problem(e, root) for e in exc.errors()]) from None


def _problem(error: Any, root: yaml.Node | None) -> str:
    loc = tuple(error["loc"])
    kind = error["type"]
    if kind == "extra_forbidden":
        msg = f"unknown key {loc[-1]!r}"
    elif kind == "missing":
        msg = "required"
    else:
        msg = str(error["msg"]).removeprefix("Value error, ")
    path = "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in loc).lstrip(".")
    line = _line(root, loc)
    where = f"line {line}: " if line else ""
    return f"{where}{path or 'file'}: {msg}"


def _line(node: yaml.Node | None, loc: tuple[Any, ...]) -> int | None:
    """The 1-based line of the deepest part of ``loc`` that exists in the YAML."""
    line = None
    for part in loc:
        if isinstance(node, yaml.MappingNode):
            pair = next(((k, v) for k, v in node.value if k.value == part), None)
            if pair is None:
                break
            line = pair[0].start_mark.line + 1
            node = pair[1]
        elif isinstance(node, yaml.SequenceNode) and isinstance(part, int):
            if part >= len(node.value):
                break
            node = node.value[part]
            line = node.start_mark.line + 1
        else:
            break
    return line
