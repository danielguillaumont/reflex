"""Signals grouped into alerts, one per credential and incident (BUILD_PLAN 17.4)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.models import Severity
from reflex_responder.sense.signals import MAX_EVIDENCE, Signal, when
from reflex_responder.text import md_text

ALERTS_FILE = "alerts.jsonl"
ALERTS_MD = "alerts.md"

# Signals for one credential this close together are one incident.
GROUP_GAP = timedelta(hours=1)

RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.WARNING: 1,
    Severity.INFO: 0,
}


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="RFX-A- and 10 hex characters, stable for the same input")
    credential: str
    principal: str | None = None
    source: str
    severity: Severity = Field(description="The highest of its signals")
    first_signal: datetime
    last_signal: datetime
    first_event: datetime = Field(description="The earliest event behind any signal")
    detectors: list[str]
    reasons: list[str]
    networks: list[str]
    evidence: list[str]
    signals: list[Signal]
    next: str = Field(description="The reflex explain command to run next")


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def next_command(source: str, credential: str, principal: str | None, leaked_at: datetime) -> str:
    """The Explain handoff. Explain needs the credential itself for GitHub and Entra, so those
    read it from standard input; placeholders in <> are things the logs don't say."""
    at = f"--leaked-at {_iso(leaked_at)}"
    if credential.startswith("person:"):  # v8.0: a phished person, not a credential
        return (
            "reflex sessions scope <sign-ins, audit, GitHub audit and Identity Center logs> "
            "--users users.json --out sessions/"
        )
    if source == "cloudtrail":
        return f"reflex explain --aws-key-id {credential} {at}"
    if source.startswith("github"):
        return f"reflex explain --stdin --github-org <org> {at}"
    if source.startswith("entra"):
        app = principal or "<app-id>"
        return (
            f"reflex explain --stdin --app-id {app} --entra-tenant <tenant-id> "
            f"--workspace <workspace-id> {at}"
        )
    return f"reflex explain --stdin {at}"


def _alert(group: list[Signal]) -> Alert:
    first = group[0]
    first_event = min(s.first_event for s in group)
    # Explain looks from the leak onward: a scanner's commit time beats the first use seen.
    leaked_at = min([first_event, *(s.exposed_at for s in group if s.exposed_at)])
    principal = next((s.principal for s in group if s.principal), None)
    refs: list[str] = []
    for s in group:
        refs += [r for r in s.evidence if r not in refs]
    digest = hashlib.sha256(f"{first.credential}|{_iso(first.time)}".encode()).hexdigest()
    return Alert(
        id=f"RFX-A-{digest[:10]}",
        credential=first.credential,
        principal=principal,
        source=first.source,
        severity=max((s.severity for s in group), key=RANK.__getitem__),
        first_signal=first.time,
        last_signal=group[-1].time,
        first_event=first_event,
        detectors=sorted({s.detector for s in group}),
        reasons=[f"{s.detector} {s.title}: {s.reason}" for s in group],
        networks=sorted({n for s in group for n in s.networks}),
        evidence=refs[:MAX_EVIDENCE],
        signals=group,
        next=next_command(first.source, first.credential, principal, leaked_at),
    )


def group(signals: list[Signal]) -> list[Alert]:
    """One alert per credential per incident: a signal within GROUP_GAP of the previous one for
    the same credential joins its alert. Alerts come back most severe first, then by time."""
    by_cred: dict[str, list[list[Signal]]] = {}
    for s in sorted(signals, key=lambda s: (s.time, s.detector)):
        runs = by_cred.setdefault(s.credential, [])
        if runs and s.time - runs[-1][-1].time <= GROUP_GAP:
            runs[-1].append(s)
        else:
            runs.append([s])
    alerts = [_alert(g) for runs in by_cred.values() for g in runs]
    return sorted(alerts, key=lambda a: (-RANK[a.severity], a.first_signal, a.credential))


def save(alerts: list[Alert], folder: Path) -> tuple[Path, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    jsonl = folder / ALERTS_FILE
    with jsonl.open("w", encoding="utf-8", newline="\n") as fh:
        for a in alerts:
            fh.write(a.model_dump_json() + "\n")
    md = folder / ALERTS_MD
    md.write_text(markdown(alerts), encoding="utf-8", newline="\n")
    return jsonl, md


def markdown(alerts: list[Alert]) -> str:
    lines = ["# Reflex Sense alerts", ""]
    if not alerts:
        lines += ["No alerts.", ""]
        return "\n".join(lines)
    lines += [
        f"{len(alerts)} alert(s). Times are log times (UTC). Each alert ends with the "
        "`reflex explain` command that finds out what the credential did.",
        "",
        "| Alert | Severity | Credential | Who | First signal | Detectors |",
        "|---|---|---|---|---|---|",
    ]
    for a in alerts:
        lines.append(
            f"| {a.id} | {a.severity} | `{a.credential}` | {md_text(a.principal or '-')} | "
            f"{when(a.first_signal)} | {', '.join(a.detectors)} |"
        )
    for a in alerts:
        lines += [
            "",
            f"## {a.id}: {a.severity}, `{a.credential}`",
            "",
            f"- **Who:** {md_text(a.principal or 'unknown')} ({a.source})",
            f"- **Activity from:** {when(a.first_event)}; "
            f"signals {when(a.first_signal)} to {when(a.last_signal)}",
            f"- **Networks:** {', '.join(a.networks) or 'unknown'}",
            "",
            # Reasons quote log text (user agents) the attacker chose: render it inert (v3.0).
            *[f"- {md_text(r, limit=1000)}" for r in a.reasons],
            "",
            "Next:",
            "",
            "```",
            a.next,
            "```",
            "",
            f"Evidence ({len(a.evidence)} record IDs): " + ", ".join(f"`{r}`" for r in a.evidence),
        ]
    return "\n".join(lines) + "\n"
