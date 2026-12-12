"""v0.2 S4: signals grouped into alerts, alerts.md and the Explain handoff."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from reflex_responder.models import Severity
from reflex_responder.sense.alerts import group, markdown, next_command, save
from reflex_responder.sense.signals import Signal

T0 = datetime(2026, 12, 11, 10, tzinfo=UTC)


def _sig(
    detector: str,
    minutes: float,
    *,
    cred: str = "AKIAEXAMPLE",
    severity: Severity = Severity.HIGH,
    source: str = "cloudtrail",
    exposed_at: datetime | None = None,
) -> Signal:
    t = T0 + timedelta(minutes=minutes)
    return Signal(
        detector=detector,
        title="t",
        credential=cred,
        source=source,
        time=t,
        severity=severity,
        reason="r.",
        evidence=[f"ev-{detector}-{minutes}", "shared"],
        first_event=t - timedelta(seconds=30),
        exposed_at=exposed_at,
        networks=["203.0.113.5"],
    )


def test_signals_for_one_credential_within_an_hour_are_one_alert() -> None:
    [alert] = group([_sig("RFX-S-003", 0), _sig("RFX-S-002", 50, severity=Severity.CRITICAL)])
    assert alert.detectors == ["RFX-S-002", "RFX-S-003"]
    assert alert.severity is Severity.CRITICAL
    assert alert.first_signal == T0
    assert alert.last_signal == T0 + timedelta(minutes=50)
    assert alert.evidence.count("shared") == 1
    assert len(alert.reasons) == 2


def test_a_quiet_gap_starts_a_new_incident() -> None:
    alerts = group([_sig("RFX-S-003", 0), _sig("RFX-S-003", 61)])
    assert len(alerts) == 2
    assert len({a.id for a in alerts}) == 2


def test_different_credentials_never_share_an_alert() -> None:
    alerts = group([_sig("RFX-S-003", 0), _sig("RFX-S-003", 1, cred="AKIAOTHER")])
    assert {a.credential for a in alerts} == {"AKIAEXAMPLE", "AKIAOTHER"}


def test_alerts_are_ordered_most_severe_first() -> None:
    alerts = group(
        [
            _sig("RFX-S-006", 0, cred="a", severity=Severity.MEDIUM),
            _sig("RFX-S-001", 5, cred="b", severity=Severity.CRITICAL),
        ]
    )
    assert [a.credential for a in alerts] == ["b", "a"]


def test_alert_ids_are_stable() -> None:
    assert group([_sig("RFX-S-003", 0)])[0].id == group([_sig("RFX-S-003", 0)])[0].id


def test_handoff_uses_the_leak_time_when_known() -> None:
    leak = T0 - timedelta(hours=2)
    [alert] = group([_sig("RFX-S-002", 0, exposed_at=leak)])
    assert alert.next == "reflex explain --aws-key-id AKIAEXAMPLE --leaked-at 2026-12-11T08:00:00Z"


def test_handoff_without_a_leak_time_starts_at_the_first_event() -> None:
    [alert] = group([_sig("RFX-S-003", 0)])
    assert alert.next.endswith("--leaked-at 2026-12-11T09:59:30Z")


def test_handoff_per_source() -> None:
    assert "--stdin --github-org <org>" in next_command("github:audit-log", "h", "dana", T0)
    entra = next_command("entra:signIns", "k", "app-1", T0)
    assert "--stdin --app-id app-1 --entra-tenant <tenant-id>" in entra
    assert "--app-id <app-id>" in next_command("entra:signIns", "k", None, T0)


def test_markdown_and_files(tmp_path: Path) -> None:
    alerts = group([_sig("RFX-S-003", 0)])
    jsonl, md = save(alerts, tmp_path)
    assert len(jsonl.read_text("utf-8").splitlines()) == 1
    text = md.read_text("utf-8")
    assert text.startswith("# Reflex Sense alerts")
    assert alerts[0].id in text
    assert "reflex explain --aws-key-id AKIAEXAMPLE" in text
    assert markdown([]).strip().endswith("No alerts.")
