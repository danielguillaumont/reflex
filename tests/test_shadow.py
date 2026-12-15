"""v0.3 H3: the shadow engine. Decisions, guards, blast radius and `reflex shadow`."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, app
from reflex_responder.corpus.score import markdown, score
from reflex_responder.models import Severity
from reflex_responder.sense.alerts import Alert, group
from reflex_responder.sense.baseline import Baseline, CredentialBaseline
from reflex_responder.sense.signals import Signal
from reflex_responder.shadow.engine import (
    DECISIONS_FILE,
    SHADOW_MD,
    Decision,
    Ledger,
    blast_radius,
    decide,
)
from reflex_responder.shadow.policy import Policy, default_path, load
from tests import aws_burst, github_burst, sense_logs
from tests.test_sense_gate import SCENARIOS, SENSE, Scenario, _options

TODAY = date(2026, 12, 12)
T0 = datetime(2026, 12, 11, 9, tzinfo=UTC)
USER = "arn:aws:iam::111111111111:user/"

EXPECTED = {
    "aws-burst": ("aws.deactivate_access_key", "would_act"),
    "honey": ("aws.deactivate_access_key", "would_act"),
    "github-leak": ("github.revoke_token", "would_ask"),
    "session-theft": ("aws.revoke_role_sessions", "would_act"),
    "llmjacking": ("aws.deactivate_access_key", "would_act"),
    "entra-secret": ("entra.remove_client_secret", "would_ask"),
}


def _policy(tmp_path: Path, extra: str = "") -> Path:
    text = default_path().read_text(encoding="utf-8")
    path = tmp_path / "reflex.yaml"
    path.write_text(text + extra, encoding="utf-8")
    return path


def _shadow(tmp_path: Path, s: Scenario, *extra: str) -> tuple[list[Decision], list[Alert], str]:
    out = tmp_path / "out"
    logs = [str(SENSE / name) for name in s.logs]
    result = CliRunner().invoke(
        app, ["shadow", *logs, "--out", str(out), *_options(s, tmp_path), *extra]
    )
    assert result.exit_code == 0, result.output
    decisions = [
        Decision.model_validate_json(x)
        for x in (out / DECISIONS_FILE).read_text("utf-8").splitlines()
    ]
    alerts = [
        Alert.model_validate_json(x) for x in (out / "alerts.jsonl").read_text("utf-8").splitlines()
    ]
    return decisions, alerts, result.output


# -- Each v0.2 attack yields its expected decision ---------------------------------------------


@pytest.mark.parametrize("s", SCENARIOS, ids=lambda s: s.name)
def test_each_attack_yields_its_expected_decision(s: Scenario, tmp_path: Path) -> None:
    decisions, alerts, output = _shadow(tmp_path, s)
    [alert] = [a for a in alerts if a.credential == s.credential]
    [d] = [x for x in decisions if x.parent is None and x.credential == s.credential]
    action, outcome = EXPECTED[s.name]
    assert (d.action, d.outcome) == (action, outcome)
    assert d.credential == s.credential
    assert d.alert == alert.id
    assert d.fires_at == alert.first_signal
    if outcome == "would_act":
        assert d.tier == 1
        assert d.lands_at == d.fires_at + timedelta(minutes=15)
        assert d.guard is None
    else:
        assert d.tier == 2
        assert d.lands_at is None
        assert d.guard is not None
    assert "Shadow mode: nothing was done." in output
    md = (tmp_path / "out" / SHADOW_MD).read_text("utf-8")
    assert "nothing was done" in md
    assert d.action in md


def test_the_github_token_never_reaches_a_decision_file(tmp_path: Path) -> None:
    [s] = [s for s in SCENARIOS if s.name == "github-leak"]
    _shadow(tmp_path, s)
    for path in (tmp_path / "out").iterdir():
        assert github_burst.TOKEN not in path.read_text("utf-8"), path.name


# -- Guards -----------------------------------------------------------------------------------


@pytest.mark.parametrize("s", SCENARIOS, ids=lambda s: s.name)
def test_a_never_listed_credential_is_never_would_act(s: Scenario, tmp_path: Path) -> None:
    never = (
        _policy(tmp_path)
        .read_text("utf-8")
        .replace("  credentials: []", f"  credentials: ['{s.credential}']")
    )
    path = tmp_path / "never.yaml"
    path.write_text(never, encoding="utf-8")
    decisions, _, _ = _shadow(tmp_path, s, "--policy", str(path))
    assert decisions
    assert {d.outcome for d in decisions} == {"blocked_by_never_list"}


def test_never_list_by_principal_glob(tmp_path: Path) -> None:
    [s] = [s for s in SCENARIOS if s.name == "llmjacking"]
    text = (
        _policy(tmp_path)
        .read_text("utf-8")
        .replace("  principals: []", "  principals: ['*:user/reports-*']")
    )
    path = tmp_path / "never.yaml"
    path.write_text(text, encoding="utf-8")
    [d], _, _ = _shadow(tmp_path, s, "--policy", str(path))
    assert d.outcome == "blocked_by_never_list"


def test_a_suppression_comes_before_the_never_list(tmp_path: Path) -> None:
    [s] = [s for s in SCENARIOS if s.name == "llmjacking"]
    text = _policy(tmp_path).read_text("utf-8")
    text = text.replace("  credentials: []", f"  credentials: ['{s.credential}']")
    text = text.replace(
        "suppress: []",
        f"suppress:\n  - detector: RFX-S-005\n    credential: {s.credential}\n"
        "    until: 2099-01-01\n    reason: ML pilot, ticket SEC-1\n",
    )
    path = tmp_path / "quiet.yaml"
    path.write_text(text, encoding="utf-8")
    decisions, alerts, output = _shadow(tmp_path, s, "--policy", str(path))
    assert alerts == []  # a suppressed signal raises no alert...
    [d] = decisions  # ...but the decision it would have led to is on record
    assert d.outcome == "suppressed"
    assert d.guard == "Suppressed until 2099-01-01: ML pilot, ticket SEC-1"
    assert "1 signal(s) suppressed by quiet.yaml" in output


def test_an_expired_suppression_is_refused_before_anything_runs(tmp_path: Path) -> None:
    [s] = [s for s in SCENARIOS if s.name == "llmjacking"]
    text = (
        _policy(tmp_path)
        .read_text("utf-8")
        .replace(
            "suppress: []",
            f"suppress:\n  - detector: RFX-S-005\n    credential: {s.credential}\n"
            "    until: 2020-01-01\n    reason: old\n",
        )
    )
    path = tmp_path / "old.yaml"
    path.write_text(text, encoding="utf-8")
    logs = [str(SENSE / name) for name in s.logs]
    result = CliRunner().invoke(
        app, ["shadow", *logs, "--out", str(tmp_path / "o"), "--policy", str(path)]
    )
    assert result.exit_code == EXIT_ERROR
    assert "expired on 2020-01-01" in result.output
    assert not (tmp_path / "o").exists()


def _alert(n: int, at: datetime, detector: str = "RFX-S-001") -> Alert:
    signal = Signal(
        detector=detector,
        title="t",
        credential=f"AKIA{n:012d}TEST",
        principal=f"{USER}app-{n}",
        source="cloudtrail",
        time=at,
        severity=Severity.CRITICAL,
        reason="r.",
        first_event=at,
    )
    [alert] = group([signal])
    return alert


def _caps(tmp_path: Path, per_hour: int, per_day: int) -> Policy:
    text = (
        _policy(tmp_path)
        .read_text("utf-8")
        .replace(
            "caps: {per_hour: 3, per_day: 10, order: severity, reserve_critical: 1}",
            f"caps: {{per_hour: {per_hour}, per_day: {per_day}}}",
        )
    )
    path = tmp_path / "caps.yaml"
    path.write_text(text, encoding="utf-8")
    return load(path, today=TODAY)


def test_per_hour_cap(tmp_path: Path) -> None:
    policy = _caps(tmp_path, 3, 10)
    alerts = [_alert(n, T0 + timedelta(minutes=5 * n)) for n in range(5)]
    decisions = decide(alerts, policy, Baseline())
    assert [d.outcome for d in decisions] == ["would_act"] * 3 + ["capped"] * 2
    assert decisions[3].guard == "Cap reached: 3 action(s) in the hour before."
    # An hour after the first action, there is room again.
    later = decide(
        [_alert(9, T0 + timedelta(minutes=61))],
        policy,
        Baseline(),
        ledger=Ledger(acted=[d.fires_at for d in decisions if d.outcome == "would_act"]),
    )
    assert [d.outcome for d in later] == ["would_act"]


def test_per_day_cap_and_the_ledger_carries_across_runs(tmp_path: Path) -> None:
    policy = _caps(tmp_path, 3, 4)
    ledger = Ledger()
    outcomes = []
    for n in range(6):  # one run per alert, two hours apart: the hour cap never bites
        outcomes += [
            d.outcome
            for d in decide(
                [_alert(n, T0 + timedelta(hours=2 * n))], policy, Baseline(), ledger=ledger
            )
        ]
    assert outcomes == ["would_act"] * 4 + ["capped"] * 2


def test_a_capped_credential_can_be_contained_later(tmp_path: Path) -> None:
    policy = _caps(tmp_path, 1, 10)
    ledger = Ledger()
    first = decide(
        [_alert(1, T0), _alert(2, T0 + timedelta(minutes=1))], policy, Baseline(), ledger=ledger
    )
    assert [d.outcome for d in first] == ["would_act", "capped"]
    again = decide([_alert(2, T0 + timedelta(hours=2))], policy, Baseline(), ledger=ledger)
    assert [d.outcome for d in again] == ["would_act"]


def test_one_final_decision_per_credential_and_action(tmp_path: Path) -> None:
    policy = load(default_path(), today=TODAY)
    ledger = Ledger()
    one = decide([_alert(1, T0)], policy, Baseline(), ledger=ledger)
    two = decide([_alert(1, T0 + timedelta(hours=6))], policy, Baseline(), ledger=ledger)
    assert [d.outcome for d in one] == ["would_act"]
    assert two == []  # the key is already switched off


def test_an_alert_no_policy_names_yields_no_decision(tmp_path: Path) -> None:
    policy = load(default_path(), today=TODAY)
    medium = _alert(1, T0, "RFX-S-003").model_copy(deep=True)
    medium.signals[0].severity = Severity.MEDIUM  # the default pack wants high for bursts
    assert decide([medium], policy, Baseline()) == []


# -- Blast radius -----------------------------------------------------------------------------


def _known(agents: list[str], days: list[date], source: str = "cloudtrail") -> CredentialBaseline:
    return CredentialBaseline(
        credential="AKIAEXAMPLE",
        principal=f"{USER}x",
        source=source,
        first_seen=T0 - timedelta(days=60),
        last_seen=T0 - timedelta(days=1),
        events=10,
        agents=agents,
        services=["s3", "sts"],
        days=days,
    )


def test_blast_radius_counts_recent_days_only() -> None:
    days = [(T0 - timedelta(days=n)).date() for n in (1, 2, 29, 31, 45)]
    b = blast_radius("AKIAEXAMPLE", "cloudtrail", _known(["Boto3/1.35.0"], days), T0, "breaks")
    assert b.days_used == 3
    assert b.services == ["s3", "sts"]
    assert b.last_benign_use == T0 - timedelta(days=1)
    assert b.looks_like == "machine"


@pytest.mark.parametrize(
    ("agents", "source", "looks"),
    [
        (["aws-cli/2.22.0 Python/3.12.6 Windows/11 exe/AMD64"], "cloudtrail", "person"),
        (["aws-cli/2.22.0 Python/3.12.6 Darwin/24.1.0 exe/arm64"], "cloudtrail", "person"),
        (["Boto3/1.35.0 md/Botocore#1.35.0 ua/2.0 os/linux"], "cloudtrail", "machine"),
        ([], "cloudtrail", "unknown"),
        ([], "entra:signIns", "workload"),
    ],
)
def test_blast_radius_guesses_who_uses_it(agents: list[str], source: str, looks: str) -> None:
    b = blast_radius("AKIAEXAMPLE", source, _known(agents, [], source), T0, "breaks")
    assert b.looks_like == looks
    assert b.basis


def test_blast_radius_of_a_credential_never_seen_before() -> None:
    b = blast_radius("ASIAEXAMPLE", "cloudtrail", None, T0, "breaks")
    assert (b.days_used, b.looks_like, b.last_benign_use) == (0, "unknown", None)


def test_llmjacking_blast_radius_comes_from_the_baseline(tmp_path: Path) -> None:
    [s] = [s for s in SCENARIOS if s.name == "llmjacking"]
    [d], _, _ = _shadow(tmp_path, s)
    baseline = Baseline.load(tmp_path / "out" / "baseline.json")
    known = baseline.get(sense_logs.AI_KEY)
    assert known is not None
    assert d.blast_radius.days_used == len(known.days)
    assert d.blast_radius.last_benign_use == known.last_seen
    assert d.blast_radius.services == known.services


# -- CLI and scoring --------------------------------------------------------------------------


def test_cli_shadow_on_benign_logs_decides_nothing(tmp_path: Path) -> None:
    logs = [str(p) for p in sorted((SENSE / "benign").glob("*.json"))]
    result = CliRunner().invoke(app, ["shadow", *logs, "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "No decisions" in result.output
    assert (tmp_path / DECISIONS_FILE).read_text("utf-8") == ""
    assert "No decisions" in (tmp_path / SHADOW_MD).read_text("utf-8")


def test_score_with_a_policy_reports_decisions(tmp_path: Path) -> None:
    from reflex_responder.corpus.generate import generate

    folder = tmp_path / "seed-2"
    generate(2, folder)
    s = score(folder, policy=load(default_path(), today=TODAY), policy_name="default.yaml")
    assert s.decisions
    main = [a for a in s.attacks if not a.label.variant]
    for a in main:
        assert a.outcomes, a.label.kind
        if a.contained_at:
            assert a.lands_at == a.contained_at + timedelta(minutes=15)
    assert s.wrong_containments == []  # a tuning seed: the default pack is tuned on it
    asked = {a.label.kind for a in main if a.outcomes == ["would_ask"]}
    assert asked <= {"github-leak", "entra-secret"}
    for w in s.wrong_containments:
        assert w.verdict == "benign"
        assert w.decision.outcome == "would_act"
    md = markdown(s)
    assert "## Shadow decisions (policy `default.yaml`)" in md
    assert (
        f"**Wrong containments** (`would_act` on a benign credential): "
        f"**{len(s.wrong_containments)}**" in md
    )


def test_score_without_a_policy_has_no_decisions(tmp_path: Path) -> None:
    from reflex_responder.corpus.generate import generate

    folder = tmp_path / "seed-3"
    generate(3, folder, days=14)
    s = score(folder)
    assert s.decisions == []
    assert "Shadow decisions" not in markdown(s)


def test_an_attack_on_a_key_already_switched_off_shows_the_earlier_decision(
    tmp_path: Path,
) -> None:
    from reflex_responder.corpus.generate import generate

    # Acting on every burst, not just high ones, switches off a person's key on seed 2 two
    # days before llmjacking uses it.
    eager = tmp_path / "eager.yaml"
    eager.write_text(
        default_path()
        .read_text("utf-8")
        .replace(
            "{detectors: [RFX-S-003], provider: aws, min_severity: high}",
            "{detectors: [RFX-S-003], provider: aws}",
        ),
        encoding="utf-8",
    )
    folder = tmp_path / "seed-2"
    generate(2, folder)
    s = score(folder, policy=load(eager, today=TODAY), policy_name="eager.yaml")
    [early] = [a for a in s.attacks if a.label.kind == "llmjacking"]
    assert early.outcomes == ["earlier would_act"]
    assert early.contained_at is None
    assert early.label.credential in [w.decision.credential for w in s.wrong_containments]


def test_lineage_follows_what_the_leaked_key_made(tmp_path: Path) -> None:
    """aws-burst: the leaked key creates a second key and starts a role session during the
    burst. Lineage (v2.0) decides on both, through the same guards."""
    s = next(x for x in SCENARIOS if x.name == "aws-burst")
    decisions, _, _ = _shadow(tmp_path, s)
    children = {(d.credential, d.action, d.outcome) for d in decisions if d.parent}
    assert children == {
        (aws_burst.CHILD_KEY, "aws.deactivate_access_key", "would_act"),
        (aws_burst.SESSION_KEY, "aws.revoke_role_sessions", "would_act"),
        # v3.0: the second key created an IAM user, which outlives both keys: a human removes it
        ("iam:CreateUser:svc-backup", "aws.remove_foothold", "would_ask"),
    }
    parents = {d.credential: d.parent for d in decisions if d.parent}
    assert parents.pop("iam:CreateUser:svc-backup") == aws_burst.CHILD_KEY
    assert set(parents.values()) == {s.credential}
