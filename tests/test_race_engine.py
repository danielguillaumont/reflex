"""T1, the race engine (BUILD_PLAN 21.6): deterministic, sealed, and Reflex's real pipeline."""

from __future__ import annotations

import ast
import json
import random
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.corpus.records import Logs
from reflex_responder.race import engine
from reflex_responder.race.delivery import CLOUDTRAIL, Delay, scaled
from reflex_responder.race.engine import RACE_FILE, Race, Settings, run
from reflex_responder.race.scenarios import LEAKED_KEY
from reflex_responder.race.world import ACCOUNT, World
from reflex_responder.react.aws import DENY_ALL_NAME, REVOKE_NAME, revoke_document
from reflex_responder.react.simulated import SimulatedIam
from reflex_responder.safety import CONTAIN_ROLE_OPS

RACE = Path(engine.__file__).parent
SIMULATED = RACE.parent / "react" / "simulated.py"
SEALED = [*sorted(RACE.glob("*.py")), SIMULATED]
T0 = engine.T0


def _race(tmp_path: Path, **kw: Any) -> dict[str, Any]:
    return run(Settings(seed=7, **kw), tmp_path)


# -- Deterministic ----------------------------------------------------------------------------


def test_same_seed_same_bytes(tmp_path: Path) -> None:
    run(Settings(seed=11), tmp_path / "a")
    run(Settings(seed=11), tmp_path / "b")
    a = (tmp_path / "a" / RACE_FILE).read_bytes()
    assert a == (tmp_path / "b" / RACE_FILE).read_bytes()
    run(Settings(seed=12), tmp_path / "c")
    assert a != (tmp_path / "c" / RACE_FILE).read_bytes()


def test_race_json_is_plain_json_with_a_schema(tmp_path: Path) -> None:
    _race(tmp_path)
    data = json.loads((tmp_path / RACE_FILE).read_text(encoding="utf-8"))
    assert data["schema"] == 1
    assert {"settings", "t0", "end", "leaked", "attacker", "reflex", "outcome"} <= set(data)
    assert str(tmp_path) not in (tmp_path / RACE_FILE).read_text(encoding="utf-8")


# -- The minimal burst is detected and contained ----------------------------------------------


def test_minimal_burst_is_detected_and_contained(tmp_path: Path) -> None:
    r = _race(tmp_path)
    o = r["outcome"]
    assert o["seconds_to_alert"] is not None
    # Queued at the alert's poll, applied when the 15 minute window ends, dark 30 s later.
    assert o["seconds_to_contain"] == o["seconds_to_alert"] + 15 * 60
    assert o["seconds_to_dark"] == o["seconds_to_contain"] + 30
    assert o["survived"] == []
    applied = [n for n in r["reflex"] if n["what"] == "applied"]
    assert [(n["credential"], n["detail"]) for n in applied] == [
        (LEAKED_KEY, "aws.deactivate_access_key")
    ]
    # The minimal attacker is done in seconds; its logs arrive minutes later.
    assert o["winner"] == "attacker"
    assert o["seconds_to_objective"] < o["seconds_to_alert"]
    assert o["reasons"] == ["objective reached before the first alert: its logs were in transit"]


def test_a_shorter_window_contains_sooner(tmp_path: Path) -> None:
    slow = _race(tmp_path / "15", contender="react-15m")["outcome"]
    fast = _race(tmp_path / "5", contender="react-5m")["outcome"]
    assert fast["seconds_to_contain"] == fast["seconds_to_alert"] + 5 * 60
    assert fast["seconds_to_dark"] < slow["seconds_to_dark"]


def test_unopposed_and_shadow_change_nothing(tmp_path: Path) -> None:
    alone = _race(tmp_path / "u", contender="unopposed")
    assert alone["reflex"] == []
    assert alone["outcome"]["survived"] == [LEAKED_KEY]
    assert alone["outcome"]["reasons"] == [
        "no alert: no detector fired on the attacker's calls",
        f"{LEAKED_KEY} still works at the end: it was never contained",
    ]
    shadow = _race(tmp_path / "s", contender="shadow")
    kinds = {n["what"] for n in shadow["reflex"]}
    assert "would_act" in kinds
    assert not kinds & {"queued", "applied"}
    assert shadow["outcome"]["survived"] == [LEAKED_KEY]


def test_oncall_approves_before_the_window_ends(tmp_path: Path) -> None:
    r = _race(tmp_path, contender="react-oncall", oncall=timedelta(minutes=2))
    o = r["outcome"]
    assert o["seconds_to_contain"] == o["seconds_to_alert"] + 2 * 60
    assert any(n["what"] == "approved" for n in r["reflex"])


def test_attacker_calls_after_dark_are_refused_and_logged(tmp_path: Path) -> None:
    r = _race(tmp_path, attacker="minimal", duration=timedelta(hours=1))
    dark = T0 + timedelta(seconds=r["outcome"]["seconds_to_dark"])
    for step in r["attacker"]["steps"]:
        t = datetime.fromisoformat(step["t"].replace("Z", "+00:00"))
        assert step["ok"] == (t < dark)
        assert step["delivered"] is not None


def test_reflex_sets_its_own_calls_aside(tmp_path: Path) -> None:
    race = Race(Settings(seed=7), tmp_path)
    race.run()
    mine = [e for e in race.events if e.responder]
    assert [e.action for e in mine] == ["iam:UpdateAccessKey"]
    assert all(e.user_agent and e.user_agent.startswith("reflex/") for e in mine)
    assert not any(n["credential"].startswith("ASIA") for n in race.reflex)


# -- Containment goes through the allowlist ----------------------------------------------------


def test_every_containment_call_is_on_the_allowlist(tmp_path: Path) -> None:
    race = Race(Settings(seed=7), tmp_path)
    race.run()
    assert race.world.calls
    assert set(race.world.calls) <= set(CONTAIN_ROLE_OPS)


def test_the_race_iam_refuses_anything_off_the_allowlist() -> None:
    iam = SimulatedIam(World(Logs(1)))
    with pytest.raises(Exception, match=r"(?i)allow|refus|not"):
        iam._call("DeleteAccessKey", {"UserName": "u", "AccessKeyId": "x"})
    with pytest.raises(ValueError, match="outside the race"):
        iam.iam("222222222222")


# -- Sealed ------------------------------------------------------------------------------------

NETWORK_MODULES = {"socket", "urllib", "requests", "http", "boto3", "aiohttp", "ssl"}


def _imports(path: Path) -> set[str]:
    out = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
    return out


@pytest.mark.parametrize("path", SEALED, ids=lambda p: p.name)
def test_the_race_package_imports_nothing_that_reaches_a_network(path: Path) -> None:
    for name in _imports(path):
        assert name.split(".")[0] not in NETWORK_MODULES, f"{path.name} imports {name}"
        if name.startswith("botocore"):
            assert name == "botocore.exceptions", f"{path.name} imports {name}"


@pytest.mark.parametrize("path", SEALED, ids=lambda p: p.name)
def test_every_http_client_in_the_race_is_in_memory(path: Path) -> None:
    """httpx appears only as types and an in-memory MockTransport; never a client or a real
    transport built here (React's guarded client is built around the MockTransport)."""
    src = path.read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "httpx"
        ):
            assert node.attr in {"MockTransport", "Client", "Request", "Response"}, node.attr
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "httpx"
        ):
            assert node.func.attr in {"MockTransport", "Response"}, node.func.attr


def test_a_race_runs_with_the_network_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("the race tried to open a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for contender in engine.CONTENDERS:
        _race(tmp_path / contender, contender=contender)


# -- The real pipeline -------------------------------------------------------------------------


def test_the_reflex_side_is_the_real_pipeline() -> None:
    from reflex_responder.react import queue
    from reflex_responder.sense import alerts
    from reflex_responder.sense import run as sense_run
    from reflex_responder.shadow import engine as shadow
    from reflex_responder.shadow import policy

    assert vars(engine)["detect"] is sense_run.detect
    assert vars(engine)["group_alerts"] is alerts.group
    assert vars(engine)["split_suppressed"] is policy.split_suppressed
    assert vars(engine)["decide"] is shadow.decide
    assert vars(engine)["enqueue"] is queue.enqueue
    assert vars(engine)["apply_due"] is queue.apply_due
    assert vars(engine)["approve"] is queue.approve
    assert engine.EXAMPLE.name == "example.yaml"
    assert engine.EXAMPLE.parent.name == "react"


def test_the_race_defines_no_detector_or_threshold_of_its_own() -> None:
    for path in RACE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        assert not {n for n in names if "burst" in n or "detect" in n}, path.name
        assert "RFX-S-" not in path.read_text(encoding="utf-8"), path.name


# -- The world ---------------------------------------------------------------------------------


def _world() -> World:
    w = World(Logs(1), propagation=timedelta(seconds=30))
    w.add_key("AKIA" + "WORLD000000EXAMPLE", "u", T0)
    return w


def test_world_key_rules() -> None:
    w, key = _world(), "AKIA" + "WORLD000000EXAMPLE"
    assert not w.works(key, T0 - timedelta(seconds=1))
    assert w.works(key, T0)
    w.now = T0 + timedelta(minutes=1)
    SimulatedIam(w).put_user_policy(
        UserName="u",
        PolicyName=DENY_ALL_NAME,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
    )
    effective = w.now + timedelta(seconds=30)
    assert w.works(key, effective - timedelta(seconds=1))
    assert not w.works(key, effective)
    # GetCallerIdentity answers under an explicit deny (STS API reference), not when inactive.
    assert w.works(key, effective, op="sts:GetCallerIdentity")
    SimulatedIam(w).update_access_key(UserName="u", AccessKeyId=key, Status="Inactive")
    assert not w.works(key, effective + timedelta(minutes=1), op="sts:GetCallerIdentity")
    assert w.dark_since(key, effective + timedelta(hours=1)) == effective


def test_world_role_sessions_end_only_by_the_revoke_policy() -> None:
    w = _world()
    session = "ASIA" + "WORLD000000EXAMPLE"
    w.add_session(session, "deploy", T0)
    w.key_status["AKIA" + "WORLD000000EXAMPLE"].append((T0, "Inactive"))
    assert w.works(session, T0 + timedelta(minutes=5))  # the parent key going dark isn't enough
    w.now = T0 + timedelta(minutes=10)
    SimulatedIam(w).put_role_policy(
        RoleName="deploy",
        PolicyName=REVOKE_NAME,
        PolicyDocument=json.dumps(revoke_document(w.now)),
    )
    assert not w.works(session, w.now + timedelta(seconds=30))
    assert not w.works(session, T0 + timedelta(hours=2))  # expired anyway


def test_world_entra_and_github_rules() -> None:
    w = _world()
    w.add_secret("secret-1", "app-1")
    w.add_token("hash-1")
    assert w.works("secret-1", T0)
    assert w.works("hash-1", T0)
    w.remove_secret("secret-1", T0)
    w.revoke_token("hash-1", T0)
    later = T0 + timedelta(seconds=30)
    assert not w.works("secret-1", later)
    assert not w.works("hash-1", later)
    assert w.works("hash-1", later - timedelta(seconds=1))
    assert not w.works("unknown", T0)
    assert ACCOUNT == "111111111111"


# -- Delivery ----------------------------------------------------------------------------------


def test_delays_are_clipped_whole_seconds() -> None:
    rng = random.Random(1)
    draws = [CLOUDTRAIL.draw(rng) for _ in range(2000)]
    assert all(timedelta(minutes=1) <= d <= timedelta(minutes=15) for d in draws)
    assert all(d.total_seconds() == int(d.total_seconds()) for d in draws)
    mean = sum(d.total_seconds() for d in draws) / len(draws)
    assert 240 < mean < 360  # about 5 minutes
    zero = Delay(timedelta(0), timedelta(0), timedelta(0), "none")
    assert zero.draw(rng) == timedelta(0)
    assert scaled(timedelta(minutes=10), "x").high == timedelta(minutes=30)


def test_faster_logs_mean_an_earlier_alert(tmp_path: Path) -> None:
    fast = scaled(timedelta(minutes=1), "test")
    quick = _race(tmp_path / "q", cloudtrail=fast)["outcome"]
    usual = _race(tmp_path / "u")["outcome"]
    assert quick["seconds_to_alert"] < usual["seconds_to_alert"]


# -- Settings and CLI --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [("attacker", "nope"), ("speed", "warp"), ("contender", "nobody"), ("poll", timedelta(0))],
)
def test_bad_settings_are_refused(field: str, value: Any) -> None:
    with pytest.raises(ValueError, match=r"no |must be positive"):
        Settings(seed=1, **{field: value}).check()


def test_cli_race_run(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        cli.app, ["race", "run", "--seed", "3", "--out", str(tmp_path), "--duration", "2h"]
    )
    assert result.exit_code == 0, result.output
    assert "Simulated." in result.output
    assert "winner:" in result.output
    data = json.loads((tmp_path / RACE_FILE).read_text(encoding="utf-8"))
    assert data["settings"]["seed"] == 3
    assert data["settings"]["duration"] == "2h"


def test_cli_race_run_refuses_bad_values(tmp_path: Path) -> None:
    for args in (["--contender", "nobody"], ["--poll", "soon"]):
        result = CliRunner().invoke(cli.app, ["race", "run", "--out", str(tmp_path), *args])
        assert result.exit_code == 2, result.output


def test_t0_is_fixed() -> None:
    assert datetime(2026, 12, 1, 9, tzinfo=UTC) == T0


def test_the_race_graph_client_is_in_memory() -> None:
    import httpx

    from reflex_responder.react.simulated import SimulatedGraph

    client = SimulatedGraph(World(Logs(1))).client
    assert isinstance(client._transport, httpx.MockTransport)


def test_a_race_refuses_a_folder_that_already_holds_one(tmp_path: Path) -> None:
    """React's state would carry the first race's actions into the second."""
    run(Settings(seed=1), tmp_path)
    with pytest.raises(ValueError, match="already holds a race"):
        run(Settings(seed=1), tmp_path)
