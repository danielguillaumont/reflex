"""The outbreak race (BUILD_PLAN 25.5 E5): published, pinned, and every race reproduces.
Simulated: the org, its credentials and the worm are made up and nothing leaves this machine."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak import scope as sc
from reflex_responder.race import outbreak as ro
from reflex_responder.race.bench import dump

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs" / "results-v5.0.json"
PINNED_V5 = "c2cea74cb6a984d2c3bb918246498c56cccd5c6dc5469ab84c77bc89de26aa23"
FIX = ROOT / "fixtures" / "outbreak" / "example"


@pytest.fixture(scope="module")
def published() -> dict:  # type: ignore[type-arg]
    data: dict = json.loads(PUBLISHED.read_text("utf-8"))  # type: ignore[type-arg]
    return data


def test_the_pinned_race_reproduces() -> None:
    assert ro.pinned_hash() == PINNED_V5


def test_it_does_not_depend_on_the_hash_seed() -> None:
    code = "from reflex_responder.race.outbreak import pinned_hash; print(pinned_hash())"
    for seed in ("0", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
        )
        assert out.stdout.strip() == PINNED_V5


def test_the_published_results_reproduce(published: dict) -> None:  # type: ignore[type-arg]
    assert dump(ro.bench(tuple(published["seeds"]))) == PUBLISHED.read_text("utf-8")
    assert published["seeds"] == list(ro.HELD_OUT)
    md = (ROOT / "docs" / "results-v5.0.md").read_text("utf-8")
    assert md == ro.markdown(published)


def test_react_v5_is_never_re_stolen(published: dict) -> None:  # type: ignore[type-arg]
    v5 = [r for r in published["races"] if r["contender"] == "react-v5"]
    assert len(v5) == 10
    for r in v5:
        assert r["re_stolen"] == 0, r["seed"]
        assert r["still_working"] == [], r["seed"]
        assert r["minutes_to_all_dead"] is not None, r["seed"]


def test_the_others_are_measured_not_flattered(published: dict) -> None:  # type: ignore[type-arg]
    """The race must be able to show a loss: without waves, rotated values are taken again."""
    for c in ("manual", "react-v3"):
        rs = [r for r in published["races"] if r["contender"] == c]
        assert sum(r["re_stolen"] for r in rs) > 0, c


@pytest.mark.parametrize("seed", [111, 115, 120])
def test_a_v5_rotation_never_has_a_live_reader(seed: int) -> None:
    """Check the rule directly: at every rotation react-v5 makes, nothing still able to read
    the credential holds a working stolen value."""
    r = ro.Race(ro.world(seed), "react-v5")
    original = r.finish

    def checked(t: int) -> None:
        now = {x for at, x in r.pending if at == t}  # done together, before the worm moves
        for x in sorted(now):
            if x.startswith("push:") or x in r.contained:
                continue
            live = [
                n
                for n in r.graph
                if x in r.graph[n]
                and n not in now
                and (
                    r.pushed.get(n.removeprefix("push:")) is not None
                    if n.startswith("push:")
                    else r.live(n)
                )
            ]
            assert live == [], (t, x, live)
        original(t)

    r.finish = checked  # type: ignore[method-assign]
    assert r.run()["re_stolen"] == 0


def test_the_world_is_fake() -> None:
    w = ro.world(111)
    assert all(r.startswith("example-org/") for r in w.repos)
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests", "socket"}
    tree = ast.parse(
        (ROOT / "src" / "reflex_responder" / "race" / "outbreak.py").read_text("utf-8")
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert not set((node.module or "").split(".")) & banned, node.module
        if isinstance(node, ast.Import):
            for a in node.names:
                assert not set(a.name.split(".")) & banned, a.name


def test_the_plan_includes_what_a_stolen_credential_can_read(tmp_path: Path) -> None:
    """A secret no poisoned job exposed, kept where an exposed key can read it, is at risk: it
    is in the plan as Possible, after the key that reads it."""
    inv = (FIX / "inventory.yaml").read_text("utf-8") + (
        "  - {name: BILLING_KEY, scope: repo, repo: example-org/web, credential: "
        '"sha256:00000000000000f7", kind: unknown, label: billing key, stored_in: '
        '["aws-secretsmanager:arn:aws:secretsmanager:us-east-1:111111111111:secret:billing"]}\n'
    )
    (tmp_path / "inventory.yaml").write_text(inv, encoding="utf-8")
    data = sc.scope(
        sc.read_ioc(FIX / "ioc.yaml"),
        workflows=FIX / "workflows",
        runs=sc.load_runs([FIX / "runs.json"]),
        inventory=sc.read_inventory(tmp_path / "inventory.yaml"),
        trusts=sc.read_trusts(FIX / "trusts.json"),
        lockfiles=FIX / "lockfiles",
    )
    assert "sha256:00000000000000f7" not in {e["credential"] for e in data["exposures"]}
    sc.write(data, tmp_path / "ob")
    p = op.make(
        op.read_exposure(tmp_path / "ob"),
        inventory=sc.read_inventory(tmp_path / "inventory.yaml"),
        reach=op.read_reach(FIX / "reach.yaml"),
    )
    wave = {c["credential"]: (w["wave"], c) for w in p["waves"] for c in w["credentials"]}
    n, row = wave["sha256:00000000000000f7"]
    assert row["grade"] == "possible"
    assert "at risk: AKIA000000051EXAMPLE" in row["label"]
    assert n > wave["AKIA000000051EXAMPLE"][0]
