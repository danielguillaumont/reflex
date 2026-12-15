"""A3, slow burn (BUILD_PLAN 22.2, goal 3): RFX-S-008 catches a recon sweep at any pace.
Tests use tuning seeds and race seeds; held-out corpus seeds 111 to 120 are for results only."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reflex_responder.corpus.generate import generate
from reflex_responder.corpus.score import score
from reflex_responder.models import Event, Result
from reflex_responder.race.engine import Settings, run
from reflex_responder.sense.baseline import build, explores
from reflex_responder.sense.detectors import recon_sweep
from reflex_responder.sense.networks import KnownNetworks, KnownRange
from reflex_responder.shadow.policy import load as load_policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "src" / "reflex_responder" / "react" / "example.yaml"
T = datetime(2026, 12, 1, 9, tzinfo=UTC)
KEY = "AKIA" + "SLOWBURN01EXAMPLE"
USER = "arn:aws:iam::111111111111:user/ci-deployer"
HOME = "198.51.100.10"
AWAY = "203.0.113.50"
SWEEP = [
    "sts:GetCallerIdentity",
    "iam:ListUsers",
    "iam:ListRoles",
    "s3:ListBuckets",
    "ec2:DescribeInstances",
    "secretsmanager:ListSecrets",
]


def _call(action: str, minutes: float, ip: str = AWAY, **kw: object) -> Event:
    fields: dict[str, object] = {
        "time": T + timedelta(minutes=minutes),
        "source": "cloudtrail",
        "action": action,
        "ip": ip,
        "credential_id": KEY,
        "principal": USER,
        "raw_ref": f"ct:{action}:{minutes}",
    }
    fields.update(kw)
    return Event.model_validate(fields)


HISTORY = build([_call("s3:PutObject", -60 * 24, HOME)], until=T)


def test_a_slow_sweep_from_a_new_network_is_high() -> None:
    # One call every 20 minutes: far too slow for the burst rule.
    window = [_call(a, 20 * i) for i, a in enumerate(SWEEP)]
    [s] = recon_sweep(window, HISTORY)
    assert (s.detector, s.severity) == ("RFX-S-008", "high")
    assert s.time == window[4].time  # the fifth new discovery call
    assert s.first_event == window[0].time
    assert "80 minutes" in s.reason
    assert AWAY in s.reason


def test_from_a_known_network_it_is_medium() -> None:
    window = [_call(a, 20 * i, HOME) for i, a in enumerate(SWEEP)]
    [s] = recon_sweep(window, HISTORY)
    assert s.severity == "medium"


def test_a_listed_range_is_known() -> None:
    vpn = KnownRange("vpn", (ipaddress.ip_network("203.0.113.0/24"),))
    ranges = KnownNetworks((vpn,))
    [s] = recon_sweep([_call(a, 20 * i) for i, a in enumerate(SWEEP)], HISTORY, ranges)
    assert s.severity == "medium"


def test_what_it_called_before_does_not_count() -> None:
    old = build([_call(a, -60 * 24, HOME) for a in SWEEP[:2]], until=T)
    assert recon_sweep([_call(a, 20 * i) for i, a in enumerate(SWEEP)], old) == []


def test_it_needs_three_services() -> None:
    iam_only = ["iam:ListUsers", "iam:ListRoles", "iam:ListGroups", "iam:ListPolicies"]
    window = [_call(a, i) for i, a in enumerate([*iam_only, "sts:GetCallerIdentity"])]
    assert recon_sweep(window, HISTORY) == []


def test_it_needs_a_day() -> None:
    window = [_call(a, 60 * 7 * i) for i, a in enumerate(SWEEP)]  # one every 7 hours
    assert recon_sweep(window, HISTORY) == []


def test_denied_calls_are_not_discovery() -> None:
    window = [_call(a, i, result=Result.DENIED) for i, a in enumerate(SWEEP)]
    assert recon_sweep(window, HISTORY) == []


def test_a_credential_with_no_history_is_at_most_medium() -> None:
    window = [_call(a, 20 * i) for i, a in enumerate(SWEEP)]
    [s] = recon_sweep(window, build([], until=T))
    assert s.severity == "medium"
    assert "no history" in s.reason


def test_github_repositories_it_never_read() -> None:
    token = "hashed-token-fake="

    def read(repo: str, minutes: float) -> Event:
        return Event(
            time=T + timedelta(minutes=minutes),
            source="github:audit-log",
            action="github:repo.download_zip",
            target=f"example-org/{repo}",
            credential_id=token,
            principal="ci-bot",
        )

    old = build([read("app", -60 * 24)], until=T)
    window = [
        read(r, 30 * i) for i, r in enumerate(["app", "web", "api", "docs", "tools", "infra"])
    ]
    [s] = recon_sweep(window, old)
    assert s.credential == token
    assert "5 repositories it never read" in s.reason
    assert explores(window[0]) == "repo:example-org/app"


def test_the_example_policy_acts_only_on_high_aws_sweeps() -> None:
    rules = load_policy(EXAMPLE, today=T.date())
    [rule] = [
        r for r in rules.policies if "RFX-S-008" in r.when.detectors and r.do.startswith("aws")
    ]
    assert (rule.do, rule.when.min_severity) == ("aws.deactivate_access_key", "high")


# -- The race (22.6, A3 done-when) ---------------------------------------------------------------


@pytest.mark.parametrize("attacker", ["aws-smash", "github-pat"])
def test_human_paced_attackers_alert(attacker: str, tmp_path: Path) -> None:
    for seed in (111, 112):
        o = run(
            Settings(seed=seed, attacker=attacker, speed="human", contender="react-v2"),
            tmp_path / f"{seed}",
        )["outcome"]
        assert o["seconds_to_alert"] is not None, (seed, o["reasons"])


def test_v1_contenders_still_race_v1_detectors(tmp_path: Path) -> None:
    o = run(
        Settings(seed=111, attacker="aws-smash", speed="human", contender="react-15m"),
        tmp_path / "v1",
    )["outcome"]
    assert o["seconds_to_alert"] is None  # as published in v1.0


# -- The corpus, on a tuning seed ----------------------------------------------------------------


def test_the_sweep_rule_on_a_tuning_seed(tmp_path: Path) -> None:
    generate(1, tmp_path / "seed-1")
    s = score(tmp_path / "seed-1", policy=load_policy(EXAMPLE, today=T.date()))
    assert s.wrong_containments == []
    caught = {a.label.kind for a in s.attacks if a.label.variant and "RFX-S-008" in a.detectors}
    assert "slow-attacker" in caught
