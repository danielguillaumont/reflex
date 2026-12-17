"""Waves and proof (BUILD_PLAN 25.2 goal 3, milestone E3). The fixture org is fake."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak import scope as sc

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "outbreak" / "example"
TRUTH = json.loads((FIX / "plan_truth.json").read_text("utf-8"))
NOW = datetime(2026, 3, 16, 9, 0, tzinfo=UTC)
runner = CliRunner()


@pytest.fixture
def scoped(tmp_path: Path) -> Path:
    data = sc.scope(
        sc.read_ioc(FIX / "ioc.yaml"),
        workflows=FIX / "workflows",
        runs=sc.load_runs([FIX / "runs.json"]),
        inventory=sc.read_inventory(FIX / "inventory.yaml"),
        trusts=sc.read_trusts(FIX / "trusts.json"),
        lockfiles=FIX / "lockfiles",
    )
    out = tmp_path / "outbreak"
    sc.write(data, out)
    return out


def _plan(folder: Path, reach: bool = True) -> dict[str, Any]:
    p = op.make(
        op.read_exposure(folder),
        inventory=sc.read_inventory(FIX / "inventory.yaml"),
        reach=op.read_reach(FIX / "reach.yaml") if reach else None,
    )
    op.write(p, folder)
    return p


def test_waves_match_the_fixture(scoped: Path) -> None:
    p = _plan(scoped)
    assert [[c["credential"] for c in w["credentials"]] for w in p["waves"]] == TRUTH["waves"]
    assert [g for w in p["waves"] for g in w["together"]] == TRUTH["together"]
    assert p["name"].startswith("example-org/changed-files")
    assert len(p["exposure_sha256"]) == 64


def test_job_tokens_are_expired_not_rotated(scoped: Path) -> None:
    p = _plan(scoped)
    waved = {c["credential"] for w in p["waves"] for c in w["credentials"]}
    expired = {e["credential"] for e in p["expired"]}
    assert expired == {f"github-token:example-org/{r}" for r in ("api", "docs", "infra", "tools")}
    assert not waved & expired


def test_without_reach_everything_is_one_wave_and_a_gap(scoped: Path) -> None:
    p = _plan(scoped, reach=False)
    assert len(p["waves"]) == 1
    assert any("no reach file" in g for g in p["gaps"])


def _graph(n: int, edges: list[tuple[int, int]]) -> dict[str, op.Node]:
    nodes = {f"c{i:02d}": op.Node(f"c{i:02d}", "unknown", "", "confirmed") for i in range(n)}
    for a, b in edges:
        if a != b:
            nodes[f"c{a:02d}"].reads.add(f"c{b:02d}")
    return nodes


def _reaches(nodes: dict[str, op.Node], a: str, b: str) -> bool:
    seen, todo = {a}, [a]
    while todo:
        for nxt in nodes[todo.pop()].reads:
            if nxt == b:
                return True
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return False


@pytest.mark.parametrize("seed", range(40))
def test_a_reader_is_never_in_a_later_wave_than_what_it_reads(seed: int) -> None:
    rnd = random.Random(seed)
    n = rnd.randint(1, 25)
    nodes = _graph(n, [(rnd.randrange(n), rnd.randrange(n)) for _ in range(rnd.randint(0, 2 * n))])
    wave = {c: i for i, w in enumerate(op.waves(nodes)) for c in w}
    assert set(wave) == set(nodes)
    for a, node in nodes.items():
        for b in node.reads:
            assert wave[a] <= wave[b]
            if wave[a] == wave[b]:
                assert _reaches(nodes, b, a), (a, b)  # same wave only when they read each other


def test_a_long_chain_and_a_big_cycle() -> None:
    chain = _graph(400, [(i, i + 1) for i in range(399)])
    assert len(op.waves(chain)) == 400
    ring = _graph(300, [(i, (i + 1) % 300) for i in range(300)])
    assert len(op.waves(ring)) == 1


def test_a_reach_file_holding_a_secret_is_refused(tmp_path: Path) -> None:
    value = "AKIA" + "Z7Q2M4K8R1T5W9Y3" + "\nsecret: " + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFAKEFA"
    bad = tmp_path / "reach.yaml"
    bad.write_text(f"reach:\n  - credential: |\n      {value}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="holds a secret value") as e:
        op.read_reach(bad)
    assert "wJalr" not in str(e.value)


# -- Status and marks ----------------------------------------------------------------------------


def _prove(heal: Path, credential: str, verdict: str) -> None:
    folder = heal / credential.replace(":", "-")
    folder.mkdir(parents=True)
    (folder / "prove-dead.json").write_text(
        json.dumps({"credential_id": credential, "fingerprint": "sha256:0", "verdict": verdict}),
        encoding="utf-8",
    )


def _status(folder: Path, *extra: str) -> tuple[int, str]:
    r = runner.invoke(app, ["outbreak", "status", "--dir", str(folder), *extra])
    return r.exit_code, r.output


def test_status_exits_9_until_the_last_credential_is_dead(scoped: Path, tmp_path: Path) -> None:
    p = _plan(scoped)
    heal, state = tmp_path / "heal", tmp_path / "state"
    state.mkdir()
    (state / "asks.json").write_text(
        json.dumps(
            {
                "RFX-K-0000000001": {
                    "id": "RFX-K-0000000001",
                    "action": "remove deploy key",
                    "credential": "sha256:00000000000000d5",
                    "done_at": None,
                }
            }
        ),
        encoding="utf-8",
    )
    args = ["--heal", str(heal), "--state", str(state)]
    order = [c["credential"] for w in p["waves"] for c in w["credentials"]]
    code, out = _status(scoped, *args)
    assert code == 9
    assert "Now: wave 1" in out
    for i, cred in enumerate(order):
        if cred.startswith(("AKIA", "sha256:00000000000000d5")):
            _prove(heal, cred, "dead")
        else:
            op.mark(
                scoped, cred, "rotated in the vendor console", NOW, out_of_order=False, heal=heal
            )
        code, _ = _status(scoped, *args)
        assert code == 9, (i, cred)  # the ask is still open, and then the rest
    asks = json.loads((state / "asks.json").read_text("utf-8"))
    asks["RFX-K-0000000001"]["done_at"] = NOW.isoformat()
    (state / "asks.json").write_text(json.dumps(asks), encoding="utf-8")
    code, out = _status(scoped, *args)
    assert code == 0, out
    assert "Outbreak closed" in out
    s = op.status(scoped, heal=heal, state=state)
    assert s["dead"] == 2
    assert s["marked"] == 4


def test_alive_and_possible_proofs_keep_it_open(scoped: Path, tmp_path: Path) -> None:
    _plan(scoped)
    heal = tmp_path / "heal"
    _prove(heal, "AKIA000000051EXAMPLE", "alive")
    s = op.status(scoped, heal=heal, state=None)
    [row] = [r for r in s["credentials"] if r["credential"] == "AKIA000000051EXAMPLE"]
    assert row["state"] == "alive"
    assert not s["complete"]
    assert any("foothold asks" in g for g in s["gaps"])


def test_marking_out_of_order_is_refused(scoped: Path) -> None:
    _plan(scoped)
    with pytest.raises(ValueError, match="earlier waves"):
        op.mark(scoped, "sha256:00000000000000a1", "revoked", NOW, out_of_order=False)
    assert op.mark(scoped, "sha256:00000000000000a1", "revoked", NOW, out_of_order=True) == 2


@pytest.mark.parametrize(
    ("credential", "reason", "match"),
    [
        ("sha256:00000000000000a1", "  ", "required"),
        ("nope", "revoked", "isn't in the plan"),
        (
            "sha256:00000000000000a1",
            "new one is npm_" + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0000",
            "secret",
        ),
        ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "revoked", "secret"),
    ],
)
def test_bad_marks_are_refused(scoped: Path, credential: str, reason: str, match: str) -> None:
    _plan(scoped)
    with pytest.raises(ValueError, match=match) as e:
        op.mark(scoped, credential, reason, NOW, out_of_order=True)
    assert "FAKEFAKE" not in str(e.value)
    assert "A1b2C3" not in str(e.value)
    assert not (scoped / op.MARKS).exists()


def test_hostile_reason_is_inert(scoped: Path) -> None:
    _plan(scoped)
    op.mark(scoped, "sha256:00000000000000a1", "ok\n<script>x</script>‮", NOW, out_of_order=True)
    row = json.loads((scoped / op.MARKS).read_text("utf-8"))
    assert "\n" not in row["reason"]
    assert "‮" not in row["reason"]


def test_cli_plan_and_mark(scoped: Path) -> None:
    r = runner.invoke(
        app,
        [
            "outbreak",
            "plan",
            "--dir",
            str(scoped),
            "--inventory",
            str(FIX / "inventory.yaml"),
            "--reach",
            str(FIX / "reach.yaml"),
        ],
    )
    assert r.exit_code == 0, r.output
    assert "6 credential(s) to rotate in 2 wave(s)" in r.output
    assert (scoped / op.PLAN_MD).read_text("utf-8").startswith("# Outbreak plan")
    r = runner.invoke(
        app, ["outbreak", "mark", "sha256:00000000000000a1", "--reason", "x", "--dir", str(scoped)]
    )
    assert r.exit_code == 1
    assert "earlier waves" in r.output
    r = runner.invoke(app, ["outbreak", "plan", "--dir", str(scoped / "none")])
    assert r.exit_code == 1
