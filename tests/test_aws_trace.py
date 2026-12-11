"""M4: Trace and Children, checked against The Burst's ground truth."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from reflex_responder.explain import Fixture, run_explain
from reflex_responder.models import Case, Phase, Result
from reflex_responder.providers.aws import AwsProvider
from reflex_responder.sources.aws import AwsSource, scrub_lookup_events
from tests import aws_burst
from tests import aws_fixture as fx


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> Case:
    folder = aws_burst.write(tmp_path_factory.mktemp("burst"))
    fixture = Fixture.load(folder)
    src = AwsSource(case_id=fx.META["case_id"], replay=fixture.store)
    return run_explain(
        fixture.ref(), AwsProvider(src), fixture.ctx(), mode="replay", synthetic=True
    )


def _sig(credential: str | None, action: str, region: str | None, time: str) -> tuple[str, ...]:
    return (str(credential), action, str(region), time[:19])


def test_every_ground_truth_action_is_found(case: Case) -> None:
    truth = aws_burst.ground_truth()
    found = {
        _sig(e.credential_id, e.action, e.region, e.time.isoformat()) for e in case.suspect_events
    }
    missing = [
        a
        for a in truth["actions"]
        if _sig(a["credential"], a["action"], a["region"], a["time"]) not in found
    ]
    assert missing == []
    assert len(truth["actions"]) == len(aws_burst.BURST) + 4


def test_every_created_credential_is_found_and_traced(case: Case) -> None:
    got = {(c.kind, c.id) for c in case.children}
    for child in aws_burst.ground_truth()["children"]:
        assert (child["kind"], child["id"]) in got
    traced = {c.id for c in case.children if c.traced}
    assert traced == {aws_burst.CHILD_KEY, aws_burst.SESSION_KEY}


def test_children_state(case: Case) -> None:
    by_id = {c.id: c for c in case.children}
    assert by_id[aws_burst.CHILD_KEY].still_exists is True
    assert by_id[aws_burst.CHILD_KEY].detail == fx.USER
    assert by_id[aws_burst.SESSION_KEY].still_exists is True  # expires 11:09, now is 10:40
    assert by_id[aws_burst.SESSION_KEY].detail == fx.OPS_ROLE
    assert by_id[aws_burst.NEW_USER].created_by == "iam:CreateUser"


def test_leak_split_and_novelty(case: Case) -> None:
    before = [e for e in case.suspect_events if e.phase is Phase.BEFORE_LEAK]
    after = [e for e in case.suspect_events if e.phase is Phase.AFTER_LEAK]
    assert len(before) == 20
    assert not any(e.novel_network for e in before)
    assert all(e.novel_network for e in after)
    assert sum(e.result is Result.DENIED for e in after) == sum(
        b[4] is not None for b in aws_burst.BURST
    )


def test_burst_is_one_group(case: Case) -> None:
    burst = [e for e in case.events if e.burst_id == 1]
    assert len(burst) == len(aws_burst.BURST)
    span = burst[-1].time - burst[0].time
    assert span <= timedelta(seconds=23)


def test_findings(case: Case) -> None:
    ids = {f.id for f in case.findings}
    assert {"RFX-E-001", "RFX-E-002", "RFX-E-003", "RFX-E-004", "RFX-E-005"} <= ids


def test_next_moves_cover_children(case: Case) -> None:
    joined = "\n".join(case.next_moves)
    assert f"--access-key-id {aws_burst.CHILD_KEY} --status Inactive" in joined
    assert "AWSRevokeOlderSessions" in joined
    assert "--role-name lab-ops-readonly" in joined
    assert f"user {aws_burst.NEW_USER}" in joined


def test_coverage_and_notes(case: Case) -> None:
    sources = [c.source for c in case.coverage]
    assert len(sources) == 3
    assert not any(f.id == "RFX-C-001" for f in case.findings)
    assert all(c.available and c.retention_days == 90 for c in case.coverage)
    assert any("management events only" in n for n in case.notes)


def test_window_longer_than_retention_is_called_out(tmp_path: Path) -> None:
    folder = aws_burst.write(tmp_path / "f")
    fixture = Fixture.load(folder)
    ctx = fixture.ctx()
    ctx.window_start = ctx.now - timedelta(days=120)
    src = AwsSource(case_id=fx.META["case_id"], replay=fixture.store)
    out = run_explain(fixture.ref(), AwsProvider(src), ctx, mode="replay", synthetic=True)
    assert any("keeps 90 days" in n for n in out.notes)
    assert any(f.id == "RFX-C-001" for f in out.findings)


def test_session_tokens_are_scrubbed() -> None:
    raw = {"responseElements": {"credentials": {"accessKeyId": "ASIA", "sessionToken": "tok"}}}
    out = scrub_lookup_events({"Events": [{"CloudTrailEvent": json.dumps(raw)}]})
    assert "tok" not in out["Events"][0]["CloudTrailEvent"]
    assert "ASIA" in out["Events"][0]["CloudTrailEvent"]
