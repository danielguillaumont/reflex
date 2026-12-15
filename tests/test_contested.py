"""v3.0 C5: the contested race. Six adversaries who know Reflex, against v2.0.0's behaviour and
v3.0's (BUILD_PLAN 23.4 and 23.6). Simulated: nothing leaves the machine.

Every key is fake and labelled; addresses are documentation ranges.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.models import Event
from reflex_responder.race import bench3
from reflex_responder.race.engine import Race, Settings
from reflex_responder.race.scenarios import ADVERSARIES, LEAKED_KEY, PROD
from reflex_responder.sense.baseline import build
from reflex_responder.shadow.policy import Caps

SEED = 7


@cache
def _race(attacker: str, contender: str) -> dict[str, Any]:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        return Race(Settings(seed=SEED, attacker=attacker, contender=contender), Path(d)).run()


def _c(attacker: str, contender: str) -> dict[str, Any]:
    out: dict[str, Any] = _race(attacker, contender)["outcome"]["contested"]
    return out


@pytest.mark.parametrize("attacker", ["camouflage", "blinder"])
def test_not_hidden(attacker: str) -> None:
    assert _c(attacker, "react-v2")["hidden"]  # v2.0.0 never saw it
    assert not _c(attacker, "react-v3")["hidden"]


def test_not_framed() -> None:
    framed = _c("framer", "react-v2")
    assert framed["benign_credentials"] == sorted(key for key, _ in PROD.values())
    assert _c("framer", "react-v3")["benign_actions"] == 0


def test_not_starved() -> None:
    v2, v3 = _c("flooder", "react-v2"), _c("flooder", "react-v3")
    assert v2["delay_alert_to_contain"] is None  # the real key was never contained
    assert v3["capped_real"] == []
    assert v3["delay_alert_to_contain"] is not None
    assert v3["delay_alert_to_contain"] <= (bench3.RATIFY + timedelta(minutes=2)).total_seconds()


def test_footholds_seen() -> None:
    v2, v3 = _c("persister", "react-v2"), _c("persister", "react-v3")
    assert v2["hidden"]
    assert v2["footholds_asked"] == []
    assert len(v3["footholds_left"]) == 2  # Reflex removes nothing: a human does
    assert len(v3["footholds_asked"]) == 2


def test_the_blinder_stops_the_trail_and_nothing_after_is_delivered() -> None:
    race = _race("blinder", "react-v3")
    stopped = race["outcome"]["contested"]["trail_stopped"]
    assert stopped is not None
    after = [
        s for s in race["attacker"]["steps"]
        if s["t"] > stopped and s["op"].startswith(("iam:", "sts:", "secretsmanager:"))
    ]  # fmt: skip
    assert after
    assert all(s["delivered"] is None for s in after)


def test_the_sleeper_is_young_to_v3_and_known_to_v2() -> None:
    v2, v3 = _race("sleeper", "react-v2"), _race("sleeper", "react-v3")
    assert v3["outcome"]["seconds_to_contain"] is not None
    assert v3["outcome"]["objective_calls"] < v2["outcome"]["objective_calls"]


# Every adversary at agentic speed against both contenders, seed 7. A change here changes the
# published v3.0 results: rerun `reflex race bench --release 3.0` and update docs.
PINNED_V3 = "17b755e9eccf9f03f89b5114af5cbcae02373a244cc55a9b905c265d17e9ad99"


def test_every_adversary_replays_byte_for_byte() -> None:
    assert bench3.pinned_hash() == PINNED_V3


# -- Baseline maturity ------------------------------------------------------------------------

UNTIL = datetime(2026, 12, 10, tzinfo=UTC)
CI = "aws-cli/2.30.1 md/command#deploy ci/github-actions"


def _e(days: float, ip: str, ua: str | None) -> Event:
    return Event(
        time=UNTIL - timedelta(days=days),
        source="cloudtrail",
        action="s3:ListBuckets",
        credential_id=LEAKED_KEY,
        ip=ip,
        user_agent=ua,
    )


def test_maturity_trusts_a_new_network_with_a_known_tool_only() -> None:
    events = [
        _e(10, "198.51.100.40", CI),
        _e(1, "198.51.100.41", CI.replace("2.30.1", "2.31.0")),  # the same tool, a new runner
        _e(1, "203.0.113.66", "Boto3/1.35.0 agent/emulated"),  # a sleeper's own tool
    ]
    [known] = build(events, until=UNTIL, maturity=timedelta(days=3)).credentials.values()
    assert "198.51.100.41" in known.networks
    assert "203.0.113.66" not in known.networks
    assert "203.0.113.66" in known.young
    [old] = build(events, until=UNTIL).credentials.values()
    assert "203.0.113.66" in old.networks  # without maturity, as before v3.0


def test_maturity_leaves_a_credential_with_no_older_history_alone() -> None:
    events = [_e(1, "203.0.113.66", "Boto3/1.35.0"), _e(0.5, "198.51.100.9", "curl/8.5.0")]
    [cb] = build(events, until=UNTIL, maturity=timedelta(days=3)).credentials.values()
    assert sorted(cb.networks) == ["198.51.100.9", "203.0.113.66"]
    assert cb.young == []


def test_severity_caps_count_both_sides_of_a_late_decision() -> None:
    t = UNTIL
    acted = [t + timedelta(minutes=5), t - timedelta(minutes=5)]
    hour = timedelta(hours=1)
    assert (
        Caps(per_hour=6, per_day=12, order="severity", reserve_critical=3).used(acted, t, hour) == 2
    )
    assert Caps(per_hour=3, per_day=10).used(acted, t, hour) == 1  # v2.0's count, unchanged


def test_every_adversary_is_a_scenario() -> None:
    assert ADVERSARIES == ("camouflage", "framer", "flooder", "blinder", "sleeper", "persister")
