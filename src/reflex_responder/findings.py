"""Finding rules RFX-E-xxx and RFX-C-xxx, evaluated over a finished case.

Every rule reads only the case model, so the same rules run for every provider.
Docs for each ID live in docs/findings/.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from reflex_responder.models import Case, Finding, Phase, Result, Severity

LONG_LIVED = timedelta(days=90)
BURST_MIN_EVENTS = 10
BURST_MIN_DENIED = 5
BURST_MIN_SERVICES = 3

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.WARNING: 3,
    Severity.INFO: 4,
}


def service_of(action: str) -> str:
    return action.split(":", 1)[0] if ":" in action else action


def evaluate(case: Case) -> list[Finding]:
    found: list[Finding] = []
    ident = case.identity
    suspect = case.suspect_events

    if ident and ident.status == "active":
        found.append(
            Finding(
                id="RFX-E-001",
                severity=Severity.HIGH,
                title="Credential is still active",
                detail=f"{case.credential.display} can still be used. Contain it first.",
            )
        )

    novel = [e for e in suspect if e.phase is Phase.AFTER_LEAK and e.novel_network]
    if novel:
        networks = sorted({e.ip for e in novel if e.ip})
        found.append(
            Finding(
                id="RFX-E-002",
                severity=Severity.CRITICAL,
                title="Used after the leak from a network never seen before",
                detail=(
                    f"{len(novel)} call(s) after the leak from {len(networks)} new network(s): "
                    + ", ".join(networks)
                ),
                refs=[e.raw_ref for e in novel if e.raw_ref][:20],
            )
        )

    if case.children:
        kinds = sorted({c.kind for c in case.children})
        found.append(
            Finding(
                id="RFX-E-003",
                severity=Severity.CRITICAL,
                title="Created a child credential or identity",
                detail=f"{len(case.children)} created: {', '.join(kinds)}. Contain these too.",
                refs=[c.id for c in case.children],
            )
        )

    tier0 = [g for g in case.grants if g.tier0]
    if tier0:
        names = sorted({g.permission for g in tier0})
        found.append(
            Finding(
                id="RFX-E-004",
                severity=Severity.HIGH,
                title="Can reach a Tier-0 permission",
                detail=f"{len(names)} Tier-0 permission(s): {', '.join(names)}",
            )
        )

    bursts: dict[int, list[int]] = defaultdict(list)
    for i, e in enumerate(suspect):
        if e.burst_id is not None:
            bursts[e.burst_id].append(i)
    sweeps = []
    for burst_id, idx in sorted(bursts.items()):
        events = [suspect[i] for i in idx]
        denied = sum(e.result is Result.DENIED for e in events)
        services = {service_of(e.action) for e in events}
        if (
            len(events) >= BURST_MIN_EVENTS
            and denied >= BURST_MIN_DENIED
            and len(services) >= BURST_MIN_SERVICES
        ):
            seconds = max((events[-1].time - events[0].time).total_seconds(), 1.0)
            sweeps.append(
                f"burst {burst_id}: {len(events)} calls in {seconds:.0f}s, "
                f"{denied} denied, {len(services)} services"
            )
    if sweeps:
        found.append(
            Finding(
                id="RFX-E-005",
                severity=Severity.HIGH,
                title="Enumeration burst: many denied calls across services in seconds",
                detail="; ".join(sweeps) + ". This is the machine-speed pattern of agentic tools.",
            )
        )

    if ident:
        created = ident.credential_created_at
        if ident.credential_expires_at is None and created is not None:
            age = case.created_at - created
            if age > LONG_LIVED:
                found.append(
                    Finding(
                        id="RFX-E-006",
                        severity=Severity.MEDIUM,
                        title="Long-lived credential",
                        detail=f"Created {age.days} days ago with no expiry. Replace it with a "
                        "short-lived credential.",
                    )
                )

    for cov in case.coverage:
        if not cov.available:
            found.append(
                Finding(
                    id="RFX-C-001",
                    severity=Severity.INFO,
                    title=f"Log source missing: {cov.source}",
                    detail=cov.reason or "Not available. Activity here is unknown, not absent.",
                )
            )
        elif cov.window_start and cov.window_start > case.window_start:
            found.append(
                Finding(
                    id="RFX-C-001",
                    severity=Severity.INFO,
                    title=f"Log source shorter than the window: {cov.source}",
                    detail=f"Covers from {cov.window_start:%Y-%m-%d %H:%M} UTC only. "
                    "Earlier activity is unknown.",
                )
            )

    return sorted(found, key=lambda f: (SEVERITY_ORDER[f.severity], f.id))
