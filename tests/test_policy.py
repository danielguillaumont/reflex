"""v0.3 H2: the policy file, the action catalog and known networks."""

from __future__ import annotations

import ast
import ipaddress
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.catalogs import containment_actions
from reflex_responder.cli import EXIT_ERROR, EXIT_SIGNALS, app
from reflex_responder.corpus.generate import generate
from reflex_responder.corpus.score import score
from reflex_responder.models import Event, Severity
from reflex_responder.sense import detectors as d
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.networks import KnownNetworks, KnownRange
from reflex_responder.sense.signals import Signal
from reflex_responder.shadow.policy import (
    Policy,
    PolicyError,
    credential_kind,
    default_path,
    load,
    split_suppressed,
)
from tests import sense_logs

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "policies.md"
SENSE = ROOT / "fixtures" / "sense"
TODAY = date(2026, 12, 12)
T0 = datetime(2026, 12, 12, 9, tzinfo=UTC)
BLOCK = re.compile(r"```yaml\n(.*?)```\s*\n(Accepted\.|Refused with: `(.*?)`)", re.S)


def _write(tmp_path: Path, text: str, name: str = "reflex.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _signal(detector: str, credential: str = "AKIAEXAMPLE", **kw: object) -> Signal:
    base: dict[str, object] = {
        "detector": detector,
        "title": "t",
        "credential": credential,
        "principal": "arn:aws:iam::111111111111:user/ci-1",
        "source": "cloudtrail",
        "time": T0,
        "severity": Severity.HIGH,
        "reason": "r.",
        "first_event": T0,
    }
    base.update(kw)
    return Signal.model_validate(base)


# -- The docs are the spec --------------------------------------------------------------------


def _examples() -> list[tuple[str, str | None]]:
    found = [(m.group(1), m.group(3)) for m in BLOCK.finditer(DOCS.read_text(encoding="utf-8"))]
    assert len(found) >= 15
    return found


@pytest.mark.parametrize("n", range(19))
def test_every_example_in_the_policy_docs(n: int, tmp_path: Path) -> None:
    examples = _examples()
    if n >= len(examples):
        pytest.skip("fewer examples")
    text, refused = examples[n]
    path = _write(tmp_path, text)
    if refused is None:
        load(path, today=TODAY)
        return
    with pytest.raises(PolicyError) as err:
        load(path, today=TODAY)
    assert refused in str(err.value)


def test_every_docs_example_is_covered() -> None:
    assert len(_examples()) == 19


def test_bad_yaml_names_the_line(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="line 4: this isn't valid YAML"):
        load(_write(tmp_path, "version: 1\nmode: shadow\npolicies: [\n"))


def test_a_list_is_not_a_policy(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="a policy file is a mapping"):
        load(_write(tmp_path, "- 1\n"))


def test_default_pack_is_valid_and_only_shadow() -> None:
    p = load(default_path(), today=TODAY)
    assert p.mode == "shadow"
    assert p.policies
    assert not p.networks
    assert not p.suppress


# -- Action catalog ---------------------------------------------------------------------------


def test_action_catalog() -> None:
    actions = containment_actions()
    # v2.0 adds two GitHub asks for lineage, v3.0 three foothold asks, v8.0 two person asks,
    # v9.0 one trust ask
    assert len(actions) == 14
    for a in actions.values():
        assert a.provider in ("aws", "entra", "github")
        assert a.tier in (1, 2)
        assert a.applies_to
        assert set(a.applies_to) <= {
            "access-key",
            "session",
            "app-secret",
            "token",
            "deploy-key",
            "webhook",
            "aws-foothold",
            "entra-foothold",
            "github-foothold",
            "person",
        }
        # v0.4 verifies a call (and builds its executor) before it can be made
        assert a.verified is (a.tier == 1)
        assert a.undo
    assert not [a for a in actions.values() if a.provider == "github" and a.tier == 1]


@pytest.mark.parametrize(
    ("credential", "source", "kind"),
    [
        ("AKIAEXAMPLE", "cloudtrail", "access-key"),
        ("ASIAEXAMPLE", "cloudtrail", "session"),
        ("key-id", "entra:signIns", "app-secret"),
        ("hash", "github:audit-log", "token"),
    ],
)
def test_credential_kinds(credential: str, source: str, kind: str) -> None:
    assert credential_kind(credential, source) == kind


# -- Matching ---------------------------------------------------------------------------------


def _policy(tmp_path: Path, body: str) -> Policy:
    return load(_write(tmp_path, f"version: 1\nmode: shadow\n{body}"), today=TODAY)


def test_rules_only_match_credentials_their_action_can_act_on(tmp_path: Path) -> None:
    p = load(default_path(), today=TODAY)
    key = p.rule_for(_signal("RFX-S-003"))
    session = p.rule_for(_signal("RFX-S-003", "ASIAEXAMPLE"))
    assert key is not None
    assert key.do == "aws.deactivate_access_key"
    assert session is not None
    assert session.do == "aws.revoke_role_sessions"
    medium = p.rule_for(_signal("RFX-S-003", severity=Severity.MEDIUM))
    assert medium is None  # min_severity: high


def test_github_signals_only_ask_a_human() -> None:
    p = load(default_path(), today=TODAY)
    rule = p.rule_for(_signal("RFX-S-002", "hash", source="github:audit-log"))
    assert rule is not None
    assert containment_actions()[rule.do].tier == 2


def test_suppression_scope_and_expiry(tmp_path: Path) -> None:
    p = _policy(
        tmp_path,
        "suppress:\n  - detector: RFX-S-005\n    principal: 'arn:aws:iam::111111111111:user/ml-*'\n"
        "    until: 2026-12-20\n    reason: pilot\n",
    )
    ml = "arn:aws:iam::111111111111:user/ml-ana"
    assert p.suppression_for(_signal("RFX-S-005", principal=ml)) is not None
    assert p.suppression_for(_signal("RFX-S-003", principal=ml)) is None
    assert p.suppression_for(_signal("RFX-S-005")) is None
    later = _signal("RFX-S-005", principal=ml, time=T0 + timedelta(days=9))
    assert p.suppression_for(later) is None  # past `until`: the signal counts again
    kept, quiet = split_suppressed([_signal("RFX-S-005", principal=ml), _signal("RFX-S-003")], p)
    assert [s.detector for s in kept] == ["RFX-S-003"]
    assert len(quiet) == 1


def test_never_list(tmp_path: Path) -> None:
    p = _policy(tmp_path, "never:\n  principals: ['*break-glass*']\n  credentials: [AKIAKEEP]\n")
    assert p.never.matches("AKIAX", "arn:aws:iam::111111111111:role/break-glass")
    assert p.never.matches("AKIAKEEP", None)
    assert not p.never.matches("AKIAX", "arn:aws:iam::111111111111:user/ci-1")


# -- Known networks in the detectors ----------------------------------------------------------

POOL = KnownNetworks(
    (
        KnownRange(
            "ci-runners",
            (ipaddress.ip_network("198.51.100.128/26"),),
            ("arn:aws:iam::111111111111:user/ci-*",),
        ),
    )
)


def test_known_ranges_are_scoped_to_principals() -> None:
    assert POOL.covers("198.51.100.130", "arn:aws:iam::111111111111:user/ci-1") == "ci-runners"
    assert POOL.covers("198.51.100.130", "arn:aws:iam::111111111111:user/alice") is None
    assert POOL.covers("198.51.100.10", "arn:aws:iam::111111111111:user/ci-1") is None
    assert POOL.covers("ec2.amazonaws.com", "arn:aws:iam::111111111111:user/ci-1") is None


def _burst(ip: str, principal: str) -> list[Event]:
    return [
        Event(
            time=T0 + timedelta(seconds=i),
            source="cloudtrail",
            action="s3:PutObject",
            ip=ip,
            user_agent="ci",
            credential_id="AKIAEXAMPLE",
            principal=principal,
            raw_ref=f"r{i}",
        )
        for i in range(8)
    ]


def _learned(principal: str) -> Baseline:
    old = _burst("198.51.100.129", principal)
    for e in old:
        e.time -= timedelta(days=2)
    return build(old, until=T0)


def test_a_burst_inside_a_known_range_is_quiet_only_for_its_principals() -> None:
    ci = "arn:aws:iam::111111111111:user/ci-1"
    assert d.new_place_burst(_burst("198.51.100.150", ci), _learned(ci), {}, POOL) == []
    assert len(d.new_place_burst(_burst("198.51.100.150", ci), _learned(ci), {})) == 1
    alice = "arn:aws:iam::111111111111:user/alice"
    assert len(d.new_place_burst(_burst("198.51.100.150", alice), _learned(alice), {}, POOL)) == 1


def test_known_ranges_never_silence_a_known_leak(tmp_path: Path) -> None:
    attacker = _write(
        tmp_path,
        "version: 1\nmode: shadow\nnetworks:\n  - name: wide\n    cidrs: ['203.0.113.0/24']\n",
    )
    args = [*map(str, sorted(SENSE.glob("*.json"))), "--out", str(tmp_path / "out")]
    leaks = ["--leaks", str(SENSE / sense_logs.LEAKS)]
    result = CliRunner().invoke(app, ["sense", *args, *leaks, "--policy", str(attacker)])
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert "RFX-S-002" in result.output  # the leaked key still alerts
    assert "203.0.113.66 was never seen" not in result.output  # the range made it known...
    assert "new user agent 'python-httpx" in result.output  # ...but a new agent still shows
    assert "RFX-S-004" in result.output  # session theft ignores ranges


def test_known_ranges_quiet_the_entra_new_network_rule() -> None:
    from reflex_responder.sense.run import run

    result = run([SENSE / sense_logs.ENTRA_FILE], window=timedelta(hours=24))
    entra = KnownNetworks((KnownRange("vendor", (ipaddress.ip_network("203.0.113.88/32"),)),))
    assert len(d.workload_new_network(result.window, result.baseline)) == 1
    assert d.workload_new_network(result.window, result.baseline, entra) == []


# -- CLI --------------------------------------------------------------------------------------


def test_cli_policy_check(tmp_path: Path) -> None:
    runner = CliRunner()
    ok = runner.invoke(app, ["policy", "check"])
    assert ok.exit_code == 0, ok.output
    assert "OK: default.yaml" in ok.output
    bad = runner.invoke(app, ["policy", "check", str(_write(tmp_path, "version: 2\nmode: x\n"))])
    assert bad.exit_code == EXIT_ERROR
    assert "line 1: version: only version 1 exists" in bad.output
    assert "line 2: mode:" in bad.output


def test_cli_sense_reports_suppressions(tmp_path: Path) -> None:
    quiet = _write(
        tmp_path,
        "version: 1\nmode: shadow\nsuppress:\n  - detector: RFX-S-005\n"
        f"    credential: {sense_logs.AI_KEY}\n    until: 2099-01-01\n    reason: pilot\n",
    )
    result = CliRunner().invoke(
        app,
        [
            "sense",
            str(SENSE / sense_logs.AI_LOG),
            "--out",
            str(tmp_path / "o"),
            "--policy",
            str(quiet),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "1 signal(s) suppressed by reflex.yaml" in result.output


# -- On a tuning corpus -----------------------------------------------------------------------


def test_runner_range_leaves_no_hosted_ci_false_alerts(tmp_path: Path) -> None:
    folder = tmp_path / "seed-1"
    generate(1, folder)
    runners = _write(
        tmp_path,
        "version: 1\nmode: shadow\nnetworks:\n  - name: hosted-runners\n"
        "    cidrs: ['198.51.100.128/26']\n"
        "    principals: ['arn:aws:iam::111111111111:user/ci-deployer-*']\n",
    )
    before = score(folder)
    after = score(folder, policy=load(runners, today=TODAY))
    assert not [f for f in after.false_positives if f.archetype == "ci-key-hosted"]
    assert len(after.false_positives) <= len(before.false_positives)
    main = [a for a in after.attacks if not a.label.variant]
    assert all(a.as_expected for a in main)


def test_shadow_never_imports_a_cloud_client() -> None:
    for package in ("shadow", "sense"):
        for path in (ROOT / "src" / "reflex_responder" / package).glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
            names += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
            bad = [n for n in names if n.startswith(("reflex_responder.sources", "boto3", "httpx"))]
            assert not bad, f"{path.name} imports {bad}"
