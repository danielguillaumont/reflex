"""The case model: everything Reflex learns about one credential.

Nothing here ever holds a secret value. ``CredentialSummary`` is built from a
``CredentialRef`` and carries only display-safe fields.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.intake import CredentialRef


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


class Grade(StrEnum):
    """How sure Reflex is about a claim."""

    CONFIRMED = "confirmed"  # evaluated by the provider, or seen in logs
    POSSIBLE = "possible"  # granted, but conditions or policies not evaluated could change it
    UNKNOWN = "unknown"  # the source needed to decide was missing


class Phase(StrEnum):
    BEFORE_LEAK = "before_leak"
    AFTER_LEAK = "after_leak"
    UNSPLIT = "unsplit"  # no leak time known


class Result(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    INFO = "info"
    WARNING = "warning"


class CredentialSummary(_Model):
    kind: str
    label: str
    display: str
    fingerprint: str
    key_id: str | None = None
    app_id: str | None = None

    @classmethod
    def from_ref(cls, ref: CredentialRef) -> CredentialSummary:
        return cls(
            kind=ref.kind.value,
            label=ref.label,
            display=ref.display,
            fingerprint=ref.fingerprint,
            key_id=ref.key_id,
            app_id=ref.app_id,
        )


class Identity(_Model):
    provider: Literal["aws", "entra", "github"]
    account: str = Field(description="AWS account ID, Entra tenant ID or GitHub org")
    principal_id: str
    principal_name: str
    principal_type: str
    owners: list[str] = Field(default_factory=list)
    status: Literal["active", "inactive", "expired", "deleted", "unknown"] = "unknown"
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    credential_id: str | None = None
    credential_created_at: datetime | None = None
    credential_expires_at: datetime | None = None


class Grant(_Model):
    permission: str
    scope: str = "*"
    via: str = "direct"
    grade: Grade
    tier0: bool = False
    note: str | None = None


class Event(_Model):
    time: datetime
    source: str
    action: str
    target: str | None = None
    result: Result = Result.SUCCESS
    ip: str | None = None
    user_agent: str | None = None
    region: str | None = None
    credential_id: str | None = None
    principal: str | None = Field(None, description="ARN, app ID or GitHub login, when known")
    phase: Phase = Phase.UNSPLIT
    novel_network: bool = False
    novel_agent: bool = False
    responder: bool = False
    burst_id: int | None = None
    raw_ref: str | None = None


class Child(_Model):
    kind: str
    id: str
    created_at: datetime | None = None
    created_by: str | None = Field(None, description="The event action that created it")
    detail: str | None = Field(None, description="Extra context, such as the role a session is for")
    still_exists: bool | None = None
    traced: bool = False


class SourceCoverage(_Model):
    source: str
    available: bool
    retention_days: int | None = None
    window_start: datetime | None = None
    window_end: datetime | None = None
    newest_event: datetime | None = None
    reason: str | None = None


class Finding(_Model):
    id: str
    severity: Severity
    title: str
    detail: str
    refs: list[str] = Field(default_factory=list)


class Case(_Model):
    schema_version: Literal[1] = 1
    case_id: str
    created_at: datetime
    reflex_version: str
    mode: Literal["live", "replay"] = "live"
    synthetic: bool = Field(False, description="True when built from a synthetic fixture")
    credential: CredentialSummary
    window_start: datetime
    window_end: datetime
    leaked_at: datetime | None = None
    identity: Identity | None = None
    grants: list[Grant] = Field(default_factory=list)
    events: list[Event] = Field(default_factory=list)
    children: list[Child] = Field(default_factory=list)
    coverage: list[SourceCoverage] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    next_moves: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def suspect_events(self) -> list[Event]:
        return [e for e in self.events if not e.responder]

    @property
    def responder_events(self) -> list[Event]:
        return [e for e in self.events if e.responder]
