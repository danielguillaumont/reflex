"""Prove dead: gather a retest, the provider's inventory and the logs, then grade
(BUILD_PLAN 20.1, goal 1).

Grades:
- **alive**: the provider accepted the old secret, or still lists it as usable.
- **dead** (Confirmed dead): the retest was refused, and the inventory shows the credential
  gone, inactive or expired, or the provider keeps no inventory a responder can read for this
  kind (GitHub classic tokens).
- **possible**: one piece of evidence says dead, but the other is missing or wasn't run.
- **unknown**: no evidence either way.

Successful use in the logs after the cut-over stops a "dead" grade: it becomes "possible", with a
critical note. Failed attempts after the cut-over are reported: someone is still trying."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Event, Result
from reflex_responder.timeline import is_responder


class Verdict(StrEnum):
    ALIVE = "alive"
    DEAD = "dead"
    POSSIBLE = "possible"
    UNKNOWN = "unknown"


class Retest(StrEnum):
    ACCEPTED = "accepted"  # the provider authenticated the old secret
    REFUSED = "refused"  # the provider refused it with an authentication error
    NOT_RUN = "not_run"  # no --probe, or no secret to test with
    UNKNOWN = "unknown"  # the call failed some other way (network, throttling, odd error)


class Inventory(StrEnum):
    ACTIVE = "active"  # listed and usable
    INACTIVE = "inactive"  # listed but switched off (AWS Inactive, Entra app disabled)
    EXPIRED = "expired"  # listed but past its end date
    GONE = "gone"  # no longer listed
    NONE_EXISTS = "none_exists"  # the provider keeps no inventory a responder can read
    UNKNOWN = "unknown"  # the source was missing or refused Reflex


DEAD_INVENTORY = frozenset({Inventory.INACTIVE, Inventory.EXPIRED, Inventory.GONE})


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Evidence(_Model):
    kind: str = Field(description="retest, inventory or logs")
    source: str = Field(description="Where it came from, such as sts:GetCallerIdentity")
    result: str
    time: datetime
    code: str | None = Field(None, description="The provider's error code; never a body")
    note: str = ""


class LogUse(_Model):
    """What the logs show about the credential around the cut-over."""

    last_success: datetime | None = None
    successes_after_cutover: int = 0
    failures_after_cutover: int = 0
    events: int = 0


class ProveDead(_Model):
    credential: str = Field(description="Display form: first 4 and last 4 characters")
    fingerprint: str
    kind: str
    credential_id: str | None = Field(
        None, description="What logs and v0.4 call it: key ID, keyId, app ID or hashed token"
    )
    verdict: Verdict
    retest: Retest
    inventory: Inventory
    logs: LogUse | None = None
    cutover: datetime | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)

    @property
    def retested_and_refused(self) -> bool:
        return self.retest is Retest.REFUSED


def log_use(events: list[Event], credential_id: str, cutover: datetime | None) -> LogUse:
    """Use of ``credential_id`` in exported logs. Reflex's own calls are left out: only those
    from Reflex's identities (v3.0), since anyone can copy its user agent. Reflex's own retest
    with the old secret is counted; it succeeds only if the secret works, and then the
    retest already says ALIVE."""
    mine = [
        e
        for e in events
        if e.credential_id == credential_id and not (e.responder or is_responder(e))
    ]
    ok = [e for e in mine if e.result is Result.SUCCESS]
    after = [e for e in mine if cutover is not None and e.time >= cutover]
    return LogUse(
        last_success=max((e.time for e in ok), default=None),
        successes_after_cutover=sum(1 for e in after if e.result is Result.SUCCESS),
        failures_after_cutover=sum(1 for e in after if e.result is not Result.SUCCESS),
        events=len(mine),
    )


def grade(retest: Retest, inventory: Inventory, logs: LogUse | None) -> tuple[Verdict, list[str]]:
    """The verdict and the reasons for it, in plain words."""
    reasons: list[str] = []
    if retest is Retest.ACCEPTED:
        return Verdict.ALIVE, ["The provider accepted the old secret: it still works."]
    if inventory is Inventory.ACTIVE:
        reasons.append("The provider still lists the credential as usable.")
        if retest is Retest.REFUSED:
            reasons.append(
                "The retest was refused, so the secret tested may not be the one that leaked."
            )
        return Verdict.ALIVE, reasons

    refused = retest is Retest.REFUSED
    listed_dead = inventory in DEAD_INVENTORY
    if refused and (listed_dead or inventory is Inventory.NONE_EXISTS):
        verdict = Verdict.DEAD
        reasons.append("The provider refused the old secret when retested.")
        if inventory is Inventory.NONE_EXISTS:
            reasons.append("The provider keeps no inventory Reflex can read for this kind.")
        else:
            reasons.append(f"The provider lists it as {inventory.value}.")
    elif refused or listed_dead:
        verdict = Verdict.POSSIBLE
        if refused:
            reasons.append("The provider refused the old secret when retested.")
            reasons.append("The inventory couldn't be read, so that isn't confirmed.")
        else:
            reasons.append(f"The provider lists it as {inventory.value}.")
            reasons.append(
                "It wasn't retested: run with --probe and the old secret to confirm."
                if retest is Retest.NOT_RUN
                else "The retest failed without an answer, so that isn't confirmed."
            )
    else:
        verdict = Verdict.UNKNOWN
        reasons.append("No evidence either way: no retest answer and no inventory.")

    if logs is not None and logs.successes_after_cutover:
        if verdict is Verdict.DEAD:
            verdict = Verdict.POSSIBLE
        reasons.append(
            f"The logs show {logs.successes_after_cutover} successful use(s) after the "
            "cut-over. Check when the removal took effect."
        )
    if logs is not None and logs.failures_after_cutover:
        reasons.append(
            f"The logs show {logs.failures_after_cutover} failed attempt(s) after the "
            "cut-over: someone is still trying the old secret."
        )
    return verdict, reasons
