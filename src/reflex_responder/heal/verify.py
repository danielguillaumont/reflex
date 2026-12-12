"""Put the evidence together: ``reflex heal verify`` (BUILD_PLAN 20.1, goal 1)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from reflex_responder.heal.inventory import InventoryResult
from reflex_responder.heal.prove import (
    Evidence,
    LogUse,
    ProveDead,
    Retest,
    grade,
)
from reflex_responder.heal.retest import RetestResult
from reflex_responder.intake import CredentialRef
from reflex_responder.ledger import Ledger, canonical

RESULT_FILE = "prove-dead.json"


def prove_dead(
    ref: CredentialRef,
    *,
    retest: RetestResult | None,
    inventory: InventoryResult,
    logs: LogUse | None,
    cutover: datetime | None,
    now: datetime,
    ledger: Ledger | None = None,
    credential_id: str | None = None,
) -> ProveDead:
    """Grade the evidence. ``retest`` is None when it wasn't run (no --probe, or no secret)."""
    evidence = []
    outcome = Retest.NOT_RUN
    if retest is not None:
        outcome = retest.outcome
        evidence.append(
            Evidence(
                kind="retest",
                source=retest.source,
                result=retest.outcome.value,
                time=now,
                code=retest.code,
                note=retest.note,
            )
        )
        if ledger is not None:
            ledger.append(
                retest.source,
                service="probe",
                params={"credential": ref.fingerprint},
                response={"outcome": retest.outcome.value, "code": retest.code},
                status=retest.outcome.value,
                mode="probe",
                now=now,
            )
    evidence.append(
        Evidence(
            kind="inventory",
            source=inventory.source,
            result=inventory.state.value,
            time=now,
            code=inventory.code,
            note=inventory.note,
        )
    )
    if logs is not None:
        evidence.append(
            Evidence(
                kind="logs",
                source="exported logs",
                result=f"{logs.events} event(s)",
                time=now,
                note=(
                    f"last success {logs.last_success.isoformat() if logs.last_success else 'none'}"
                    f"; after the cut-over: {logs.successes_after_cutover} success(es), "
                    f"{logs.failures_after_cutover} failure(s)"
                ),
            )
        )
    verdict, reasons = grade(outcome, inventory.state, logs)
    return ProveDead(
        credential=ref.display,
        fingerprint=ref.fingerprint,
        kind=ref.kind.value,
        credential_id=credential_id,
        verdict=verdict,
        retest=outcome,
        inventory=inventory.state,
        logs=logs,
        cutover=cutover,
        evidence=evidence,
        reasons=reasons,
    )


def save(result: ProveDead, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / RESULT_FILE
    path.write_text(canonical(result.model_dump(mode="json")) + "\n", encoding="utf-8")
    return path
