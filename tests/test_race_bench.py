"""T3, the benchmark (BUILD_PLAN 21.6): every race published, a pinned matrix, benign cost, and
the Sense fix the race found."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.models import Event, Result
from reflex_responder.race import bench
from reflex_responder.race.attack import SPEEDS
from reflex_responder.race.engine import policy_for
from reflex_responder.race.scenarios import PROFILES
from reflex_responder.sense import detectors
from reflex_responder.sense.baseline import Baseline, build, role_of

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "results-v1.0.md"
RESULTS_JSON = ROOT / "docs" / "results-v1.0.json"
BENIGN = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
# bench.pinned_hash(): every attacker at agentic speed against every contender, seed 7. The same
# on Linux and Windows, or the race isn't deterministic.
PINNED = "9c5bc2eb5a4f2eac3a00e1bd08f30b1f95d2019b75984c578584d71fb29ad32f"


@pytest.fixture(scope="module")
def published() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    return data


# -- Deterministic everywhere ------------------------------------------------------------------


def test_the_pinned_matrix_matches() -> None:
    assert bench.pinned_hash() == PINNED


def test_a_fresh_run_matches_the_published_races(published: dict[str, Any]) -> None:
    seed = published["seeds"][0]
    fresh = bench.matrix([seed])
    assert fresh == [r for r in published["matrix"] if r["seed"] == seed]


# -- Every race is published -------------------------------------------------------------------


def test_every_race_is_published(published: dict[str, Any]) -> None:
    assert published["seeds"] == list(bench.HELD_OUT)
    rows = published["matrix"]
    cells = {(r["seed"], r["attacker"], r["speed"], r["contender"]) for r in rows}
    assert (
        len(cells)
        == len(rows)
        == len(bench.HELD_OUT) * len(PROFILES) * len(SPEEDS) * len(bench.BENCH_CONTENDERS)
    )
    assert all(r["winner"] in ("reflex", "attacker") for r in rows)
    assert all(r["reasons"] for r in rows if r["winner"] == "attacker")


def test_the_sweep_covers_every_assumption(published: dict[str, Any]) -> None:
    cells = {(r["contender"], r["log_delay"], r["propagation"]) for r in published["sweep"]}
    assert len(cells) == (
        len(bench.SWEEP_CONTENDERS) * len(bench.SWEEP_DELAYS) * len(bench.SWEEP_PROPAGATION)
    )


def test_the_results_page_is_rendered_from_the_published_races(published: dict[str, Any]) -> None:
    assert RESULTS.read_text(encoding="utf-8") == bench.markdown(published)


def test_the_results_page_says_it_is_simulated() -> None:
    text = RESULTS.read_text(encoding="utf-8")
    assert "Simulated. Never run against a real account." in text
    assert "## Live\n\nNot measured." in text


def test_dump_round_trips(published: dict[str, Any]) -> None:
    assert json.loads(bench.dump(published)) == published


# -- Benign cost -------------------------------------------------------------------------------


def test_the_race_loop_applies_nothing_to_the_benign_fixtures() -> None:
    for row in bench.benign_fixtures(BENIGN):
        assert row["applied"] == 0, row
        assert row["by_hand"] == 0, row
        assert row["events_examined"] > 200


def test_benign_cost_is_published_for_each_policy(published: dict[str, Any]) -> None:
    rows = published["benign_corpus"]
    assert {(r["seed"], r["contender"]) for r in rows} == {
        (s, c) for s in bench.HELD_OUT for c in bench.COST_CONTENDERS
    }
    shipped = [r for r in rows if r["contender"] == "react-15m"]
    assert sum(r["applied"] for r in shipped) == 0  # v0.3's gate, unchanged


def test_react_principal_uses_only_actions_v04_has() -> None:
    shipped = policy_for("react-15m", today=bench.FIXTURE_T0.date())
    principal = policy_for("react-principal", today=bench.FIXTURE_T0.date())
    assert [r.name for r in shipped.policies] == [r.name for r in principal.policies]
    changed = {(a.do, b.do) for a, b in zip(shipped.policies, principal.policies, strict=True)
               if a.do != b.do}  # fmt: skip
    assert changed == {
        ("aws.deactivate_access_key", "aws.deny_all_inline"),
        ("entra.remove_client_secret", "entra.disable_service_principal"),
    }


# -- The Sense fix the race found ----------------------------------------------------------------

T = datetime(2026, 12, 1, 7, tzinfo=UTC)
ROLE = "arn:aws:sts::111111111111:assumed-role/ci-deploy/"
CI_IP, CI_UA = "198.51.100.80", "aws-sdk-js/3.700.0 ci/github-actions"


def _session(n: int, t: datetime, ip: str, *, calls: int = 6) -> list[Event]:
    key = f"ASIA{n:012d}EXAMPLE"[:20]
    return [
        Event(
            time=t + timedelta(seconds=i),
            source="cloudtrail",
            action=f"s3:Op{i}",
            result=Result.SUCCESS,
            ip=ip,
            user_agent=CI_UA,
            credential_id=key,
            principal=f"{ROLE}gha-run-{n}",
        )
        for i in range(calls)
    ]


def _history() -> Baseline:
    events = [e for d in range(1, 6) for e in _session(d, T - timedelta(days=d), CI_IP)]
    return build(events, until=T)


def test_role_of() -> None:
    assert role_of(f"{ROLE}gha-run-1") == ROLE
    assert role_of("arn:aws:iam::111111111111:user/u") is None
    assert role_of(None) is None


def test_a_session_whose_issuing_record_is_late_is_judged_by_its_role() -> None:
    """The race found it: CloudTrail delivers each record on its own, so a CI session's calls
    can arrive before the AssumeRole that made it."""
    baseline = _history()
    assert baseline.role_sessions(f"{ROLE}gha-run-99") is not None
    quiet = detectors.new_place_burst(_session(99, T, CI_IP), baseline, {})
    assert quiet == []


def test_a_session_from_a_new_place_still_raises_the_burst() -> None:
    baseline = _history()
    [signal] = detectors.new_place_burst(_session(99, T, "203.0.113.66"), baseline, {})
    assert "203.0.113.66 was never seen for this role's sessions" in signal.reason


def test_a_role_with_no_history_is_still_a_credential_with_no_history() -> None:
    other = "arn:aws:sts::111111111111:assumed-role/deploy-admin/agent"
    events = [e.model_copy(update={"principal": other}) for e in _session(99, T, CI_IP)]
    [signal] = detectors.new_place_burst(events, _history(), {})
    assert "the credential has no history in these logs" in signal.reason


# -- CLI ---------------------------------------------------------------------------------------


def test_cli_race_bench_small(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bench, "benign_corpus", lambda seeds: [])
    result = CliRunner().invoke(
        cli.app,
        ["race", "bench", "--seeds", "7", "--sweep-seeds", "7", "--out", str(tmp_path)],
    )
    assert result.exit_code == 0, result.output
    data = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert len(data["matrix"]) == len(PROFILES) * len(SPEEDS) * len(bench.BENCH_CONTENDERS)
    assert (tmp_path / "results.md").read_text(encoding="utf-8").startswith("# Results")


def test_cli_race_bench_refuses_bad_seeds(tmp_path: Path) -> None:
    result = CliRunner().invoke(cli.app, ["race", "bench", "--seeds", "x", "--out", str(tmp_path)])
    assert result.exit_code == 2
