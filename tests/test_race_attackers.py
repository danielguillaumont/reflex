"""T2, the attackers (BUILD_PLAN 21.6): four plans at two speeds, adapting, with stages."""

from __future__ import annotations

import ipaddress
import random
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.corpus.records import Logs
from reflex_responder.race import attack
from reflex_responder.race.attack import SPEEDS, STAGES, Attacker, Call, Held, Plan, Step
from reflex_responder.race.engine import CONTENDERS, T0, Race, Settings, run
from reflex_responder.race.scenarios import APP_SECRET, LEAKED_KEY, PROFILES, TOKEN_HASH
from reflex_responder.race.world import ACCOUNT, World

DOCS = [ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("203.0.113.0/24")]
CACHE: dict[tuple[str, str, str], dict[str, Any]] = {}


def race(tmp: Path, attacker: str, contender: str, speed: str = "agentic") -> dict[str, Any]:
    key = (attacker, contender, speed)
    if key not in CACHE:
        s = Settings(seed=7, attacker=attacker, speed=speed, contender=contender)
        CACHE[key] = run(s, tmp / "-".join(key))
    return CACHE[key]


@pytest.fixture(scope="module")
def tmp(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("races")


# -- Unopposed, every plan reaches its objective ------------------------------------------------


@pytest.mark.parametrize("speed", sorted(SPEEDS))
@pytest.mark.parametrize("attacker", PROFILES)
def test_unopposed_every_plan_reaches_its_objective(tmp: Path, attacker: str, speed: str) -> None:
    o = race(tmp, attacker, "unopposed", speed)["outcome"]
    assert o["stage_reached"] == "objective"
    assert o["winner"] == "attacker"
    assert o["steps_ok"] == o["steps_tried"]
    assert o["seconds_exposed"] == 6 * 3600


@pytest.mark.parametrize("attacker", PROFILES)
def test_stages_come_in_order(tmp: Path, attacker: str) -> None:
    steps = race(tmp, attacker, "unopposed")["attacker"]["steps"]
    seen = [s["stage"] for s in steps]
    firsts = [seen.index(s) for s in STAGES if s in seen]
    assert firsts == sorted(firsts)


def test_human_speed_is_slower(tmp: Path) -> None:
    fast = race(tmp, "aws-smash", "unopposed", "agentic")["outcome"]
    slow = race(tmp, "aws-smash", "unopposed", "human")["outcome"]
    assert slow["seconds_to_objective"] > 5 * fast["seconds_to_objective"]


# -- Against each contender, the outcome is recorded with its reason ---------------------------


@pytest.mark.parametrize("contender", CONTENDERS)
@pytest.mark.parametrize("attacker", PROFILES)
def test_every_outcome_has_its_reasons(tmp: Path, attacker: str, contender: str) -> None:
    o = race(tmp, attacker, contender)["outcome"]
    assert o["winner"] in ("reflex", "attacker")
    if o["winner"] == "attacker":
        assert o["reasons"]
    assert o["objective_calls"] <= o["steps_ok"] <= o["steps_tried"]
    if o["seconds_to_dark"] is not None:
        assert o["seconds_exposed"] == o["seconds_to_dark"]


def test_containment_limits_the_damage(tmp: Path) -> None:
    """LLMjacking: the key goes dark and the attacker is locked out, so it runs a fraction of
    the inference it runs unopposed."""
    alone = race(tmp, "aws-llmjack", "unopposed")
    held = race(tmp, "aws-llmjack", "react-5m")
    assert held["outcome"]["survived"] == []
    assert held["attacker"]["finished"].startswith("locked out")
    assert held["outcome"]["objective_calls"] * 10 < alone["outcome"]["objective_calls"]
    assert held["outcome"]["seconds_exposed"] < 3600


# -- Adapting ----------------------------------------------------------------------------------


def test_smash_switches_to_the_key_it_made(tmp: Path) -> None:
    """The finding the race exists to surface: the leaked key goes dark, the attacker carries on
    with the second key it made, from the same address, and no detector fires on that key."""
    r = race(tmp, "aws-smash", "react-5m")
    [made] = [s["made"] for s in r["attacker"]["steps"] if s["op"] == "iam:CreateAccessKey"]
    assert r["outcome"]["survived"] == [made]
    after = [s for s in r["attacker"]["steps"] if s["credential"] == made and s["ok"]]
    assert after
    leaked = [s for s in r["attacker"]["steps"] if s["credential"] == LEAKED_KEY]
    assert not leaked[-1]["ok"]
    assert not any(n["credential"] == made for n in r["reflex"] if n["what"] == "alert")


def _attacker(world: World, plan: Plan) -> Attacker:
    key = "AKIA" + "ADAPT00000EXAMPLE"
    world.add_key(key, "u", T0)
    return Attacker(plan, Held(key, "aws_key", T0, user="u"), world, Logs(3),
                    random.Random(3), SPEEDS["agentic"])  # fmt: skip


def test_a_refused_session_is_replaced_with_a_new_one() -> None:
    world = World(Logs(3))
    assume = Call("sts:AssumeRole", makes="session", request={"roleArn": attack.ADMIN_ROLE})
    plan = Plan(
        (
            Step("escalation", (assume,)),
            Step("objective", (Call("s3:ListBuckets"), Call("s3:ListBuckets")), uses="session"),
        )
    )
    a = _attacker(world, plan)
    t = a.act(T0)
    assert t is not None
    [first] = [h for h in a.held if h.kind == "session"]
    t = a.act(t)
    assert t is not None
    world.sessions[first.credential].expires_at = t  # the first session ends
    a.act(t)
    sessions = [h for h in a.held if h.kind == "session"]
    assert len(sessions) == 2
    assert [x.ok for x in a.attempts[-3:]] == [False, True, True]  # refused, re-assumed, used
    assert a.attempts[-2].op == "sts:AssumeRole"


def test_locked_out_when_nothing_works() -> None:
    world = World(Logs(3))
    a = _attacker(world, Plan((Step("recon", (Call("s3:ListBuckets"),)),),
                              dwell=Call("s3:ListBuckets")))  # fmt: skip
    t = a.act(T0)
    assert t is not None
    world.key_status[a.leaked.credential].append((T0, "Inactive"))
    assert a.act(t) is None
    assert a.finished == "locked out: every credential it holds was refused"


def test_entra_secret_it_added_outlives_the_one_removed(tmp: Path) -> None:
    r = race(tmp, "entra-app", "react-oncall")
    assert any(n["what"] == "oncall" and n["credential"] == APP_SECRET for n in r["reflex"])
    [added] = [s["made"] for s in r["attacker"]["steps"] if s["op"] == "addPassword"]
    assert r["outcome"]["survived"] == [added]


def test_github_is_tier_2_and_the_deploy_key_survives(tmp: Path) -> None:
    alone = race(tmp, "github-pat", "react-15m")
    whats = {n["what"] for n in alone["reflex"] if n["credential"] == TOKEN_HASH}
    assert "would_ask" in whats
    assert "applied" not in whats
    by_hand = race(tmp, "github-pat", "react-oncall")
    assert any(n["what"] == "oncall" for n in by_hand["reflex"])
    assert TOKEN_HASH not in by_hand["outcome"]["survived"]
    assert [c.split(":")[0] for c in by_hand["outcome"]["survived"]] == ["deploy-key"]


# -- Every record stays fake -------------------------------------------------------------------


def _in_docs(ip: str) -> bool:
    return any(ipaddress.ip_address(ip) in net for net in DOCS)


@pytest.mark.parametrize("attacker", PROFILES)
def test_every_record_uses_documentation_addresses_and_the_fake_account(
    tmp_path: Path, attacker: str
) -> None:
    r = Race(Settings(seed=5, attacker=attacker, contender="react-oncall"), tmp_path)
    r.run()
    for rec in r.logs.cloudtrail:
        assert _in_docs(rec["sourceIPAddress"])
        assert rec["recipientAccountId"] == ACCOUNT
        assert rec["userIdentity"]["accountId"] == ACCOUNT
        assert rec["userIdentity"]["accessKeyId"].endswith(("EXAMPLE", "EXAMPLE0"))
    for rec in r.logs.signins:
        assert _in_docs(rec["ipAddress"])
    for rec in r.logs.audit:
        assert _in_docs(rec["actor_ip"])
    assert r.attacker.attempts
    assert r.attacker.ip.startswith("203.0.113.")


def test_no_real_model_or_vendor_names_in_the_plans() -> None:
    src = Path(attack.__file__).read_text(encoding="utf-8").lower()
    assert "fake-model" in src
    for word in ("claude", "anthropic", "openai", "gpt-"):
        assert word not in src


# -- CLI ---------------------------------------------------------------------------------------


def test_cli_runs_each_profile(tmp_path: Path) -> None:
    for attacker in PROFILES:
        result = CliRunner().invoke(
            cli.app,
            [
                "race",
                "run",
                "--attacker",
                attacker,
                "--duration",
                "1h",
                "--out",
                str(tmp_path / attacker),
            ],
        )
        assert result.exit_code == 0, result.output
        assert attacker in result.output


def test_race_window_reaches_back_a_day() -> None:
    assert timedelta(hours=24) == T0 - Race(Settings(seed=1), Path("unused")).since
