"""v6.0 F3: Salesforce event logs, bulk pulls (RFX-S-015), integration sweeps (RFX-S-016) and
the advisory hunt (BUILD_PLAN 26.2 goal 3). Synthetic logs: every ID and address is fake."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.models import Event, Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import Baseline
from reflex_responder.sense.logs import load
from reflex_responder.sense.run import detect, run
from reflex_responder.sense.salesforce import Pull
from reflex_responder.vendor import hunt as vh
from reflex_responder.vendor import scope as vs

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "vendor" / "example"
ATTACK = FIX / "eventlog" / "ApiTotalUsage.csv"
BENIGN = [
    *sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json")),
    ROOT / "fixtures" / "sense" / "benign" / "benign-salesforce.eventlog.csv",
]
SINCE = datetime(2026, 12, 12, tzinfo=UTC)
CHAT = "salesforce-app:0H4000000000001AAA"
T0 = datetime(2026, 12, 13, 10, tzinfo=UTC)
runner = CliRunner()


def test_an_event_log_reads_as_integration_events_and_pulls() -> None:
    f = load(ATTACK)
    assert f.format == "salesforce-eventlog"
    assert f.skipped == 1  # a person's own session: no connected app
    assert {e.credential_id for e in f.events} == {CHAT, "salesforce-app:0H4000000000002AAA"}
    assert all(e.user_agent is None for e in f.events)  # USER_AGENT is a numeric code
    assert all(e.principal and e.principal.startswith("005") for e in f.events)
    assert sum(p.rows for p in f.pulls if p.entity == "Case") == 42_000


def test_the_attack_raises_a_critical_bulk_pull_and_a_sweep() -> None:
    signals = detect(run([ATTACK], window=timedelta(days=1), since=SINCE))
    by = {s.detector: s for s in signals}
    assert set(by) == {d.BULK_PULL, d.INTEGRATION_SWEEP}
    pull = by[d.BULK_PULL]
    assert pull.credential == CHAT
    assert pull.severity == Severity.CRITICAL
    assert "Case (42,000)" in pull.reason
    assert "never read Case, Opportunity, User before" in pull.reason
    assert pull.networks == ["198.51.100.10", "203.0.113.50"]
    sweep = by[d.INTEGRATION_SWEEP]
    assert "6 integration tokens were first used from 203.0.113.50" in sweep.reason
    assert sweep.time < pull.time  # the sweep comes first, as in the Gainsight reports


def test_benign_logs_raise_neither() -> None:
    signals = detect(run(BENIGN, window=timedelta(days=2), since=SINCE))
    assert not [s for s in signals if s.detector in {d.BULK_PULL, d.INTEGRATION_SWEEP}]
    sf = detect(run(BENIGN[-1:], window=timedelta(days=2), since=SINCE))
    assert sf == []


def _pulls(rows: list[tuple[int, str, int]], app: str = CHAT) -> list[Pull]:
    """(minutes from T0, entity, rows)"""
    return [
        Pull(T0 + timedelta(minutes=m), app, "005000000000001AAA", e, n, "203.0.113.9", f"x#{i}")
        for i, (m, e, n) in enumerate(rows)
    ]


def test_bulk_pull_thresholds() -> None:
    history = _pulls([(-24 * 60, "Account", 2_000)])
    under = history + _pulls([(0, "Account", 9_999)])
    assert d.bulk_pull(under, since=T0) == []
    known_big = history + _pulls([(0, "Account", 19_999)])
    assert d.bulk_pull(known_big, since=T0) == []  # under ten times its busiest hour
    ten_x = history + _pulls([(0, "Account", 20_000)])
    [s] = d.bulk_pull(ten_x, since=T0)
    assert s.severity == Severity.HIGH
    new_object = history + _pulls([(0, "Lead", 10_000)])
    [s] = d.bulk_pull(new_object, since=T0)
    assert "never read Lead before" in s.reason
    first = _pulls([(0, "Account", 10_000)])
    [s] = d.bulk_pull(first, since=T0)
    assert "no history for it before the window" in s.reason
    huge = history + _pulls([(0, "Account", 100_000)])
    assert d.bulk_pull(huge, since=T0)[0].severity == Severity.CRITICAL
    spread = history + _pulls([(0, "Account", 9_000), (61, "Account", 9_000)])
    assert d.bulk_pull(spread, since=T0) == []  # never 10,000 within one hour


def _event(minute: int, user: str, ip: str = "203.0.113.7", app: str = CHAT) -> Event:
    return Event(
        time=T0 + timedelta(minutes=minute),
        source="salesforce",
        action="ApiTotalUsage:query",
        ip=ip,
        credential_id=app,
        principal=user,
        raw_ref=f"e#{minute}",
    )


def test_integration_sweep_thresholds() -> None:
    users = [f"00500000000000{i}AAA" for i in range(1, 7)]
    four = [_event(i, u) for i, u in enumerate(users[:4])]
    assert d.integration_sweep(four, Baseline()) == []
    five = [_event(i, u) for i, u in enumerate(users[:5])]
    [s] = d.integration_sweep(five, Baseline())
    assert s.credential == CHAT
    late = [_event(i * 20, u) for i, u in enumerate(users[:5])]
    assert d.integration_sweep(late, Baseline()) == []  # 80 minutes apart end to end
    known = Baseline.model_validate(
        {
            "credentials": {
                CHAT: {
                    "credential": CHAT,
                    "source": "salesforce",
                    "first_seen": T0.isoformat(),
                    "last_seen": T0.isoformat(),
                    "networks": ["203.0.113.7"],
                }
            }
        }
    )
    assert d.integration_sweep(five, known) == []  # its usual network


def test_hunt_grades_iocs_confirmed_and_named_apps_possible(tmp_path: Path) -> None:
    adv = vs.read_advisory(FIX / "advisory.yaml")
    named = adv.model_copy(
        update={"apps": adv.apps.model_copy(update={"salesforce": ["0H4000000000001AAA"]})}
    )
    narrow = named.model_copy(
        update={"window": named.window.model_copy(update={"start": T0 - timedelta(days=1)})}
    )
    data = vh.hunt(narrow, [ATTACK])
    [hit] = data["hits"]
    assert hit["grade"] == "confirmed"
    assert hit["events"] > 13  # the vendor's own traffic in the window comes with it
    assert any("network the advisory lists" in w for w in hit["why"])
    assert any("doesn't list" in w for w in hit["why"])
    assert "no cloudtrail log was given: matches there are unknown, not absent" in data["gaps"]
    quiet = named.model_copy(update={"iocs": vs.Iocs()})
    [hit] = vh.hunt(quiet, [ATTACK])["hits"]
    assert hit["grade"] == "possible"


def test_hunt_cli_exits_5_on_a_confirmed_match(tmp_path: Path) -> None:
    r = runner.invoke(
        app,
        [
            "vendor", "hunt", str(ATTACK), "--advisory", str(FIX / "advisory.yaml"),
            "--out", str(tmp_path),
        ],
    )  # fmt: skip
    assert r.exit_code == EXIT_SIGNALS, r.output
    assert f"Confirmed: {CHAT}, 13 event(s)" in r.output
    data = json.loads((tmp_path / "hunt.json").read_text("utf-8"))
    assert data["kind"] == "vendor-hunt"
    r = runner.invoke(
        app,
        [
            "vendor", "hunt", str(BENIGN[-1]), "--advisory", str(FIX / "advisory.yaml"),
            "--out", str(tmp_path / "b"),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output


def test_sense_reads_the_event_log(tmp_path: Path) -> None:
    r = runner.invoke(
        app,
        ["sense", str(ATTACK), "--since", SINCE.isoformat(), "--out", str(tmp_path)],
    )
    assert r.exit_code == EXIT_SIGNALS, r.output
    alerts = (tmp_path / "alerts.jsonl").read_text("utf-8")
    assert d.BULK_PULL in alerts
    assert d.INTEGRATION_SWEEP in alerts


def test_hostile_csv_text_is_inert(tmp_path: Path) -> None:
    hostile = "<script>alert(1)</script>‮ https://evil.example/x"
    csv = (
        '"EVENT_TYPE","TIMESTAMP_DERIVED","USER_ID","CLIENT_IP","CONNECTED_APP_ID",'
        '"ENTITY_NAME","ROWS_PROCESSED"\n'
        f'"ApiTotalUsage","2026-12-13T10:00:00.000Z","{hostile}","203.0.113.50",'
        f'"0H4000000000001AAA","{hostile}","5"\n'
    )
    path = tmp_path / "x.csv"
    path.write_text(csv, encoding="utf-8")
    data = vh.hunt(vs.read_advisory(FIX / "advisory.yaml"), [path])
    vh.write(data, tmp_path / "out")
    for name in ("hunt.json", "hunt.md"):
        text = (tmp_path / "out" / name).read_text("utf-8")
        assert "‮" not in text
        assert "https://evil" not in text
    assert "<script>" not in (tmp_path / "out" / "hunt.md").read_text("utf-8")
