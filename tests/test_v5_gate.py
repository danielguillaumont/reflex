"""The v5.0 release gate (BUILD_PLAN 25.6): Outbreak scopes what a poisoned action or package
exposed, rotates readers first, proves the end, and its outbreak mode is bounded; and nothing
earlier moved. Fake credentials and documentation values throughout."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from reflex_responder import safety
from reflex_responder.cli import app
from reflex_responder.console.bundle import build
from reflex_responder.console.site import build as build_site
from reflex_responder.outbreak import mode
from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak import scope as sc
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race import outbreak as ro

ROOT = Path(__file__).resolve().parents[1]
OUTBREAK = ROOT / "src" / "reflex_responder" / "outbreak"
FIX = ROOT / "fixtures" / "outbreak" / "example"
NOTES = ROOT / "docs" / "release-notes" / "v5.0.0.md"
RESULTS5 = ROOT / "docs" / "results-v5.0.json"

# The same pins as the v1.0 to v4.0 gates, and v5.0's own.
ALLOWLISTS_V1 = "71f3b687bcc2564f49c9ca53ec80785eba8acfb7891e536aad52a64440511e9c"
PINNED_V1 = "9c5bc2eb5a4f2eac3a00e1bd08f30b1f95d2019b75984c578584d71fb29ad32f"
PINNED_V2 = "6eddccd82229e0c0a1eaea32b363449946638cacdd4eb82db8a7c6e2587c090b"
PINNED_V3 = "17b755e9eccf9f03f89b5114af5cbcae02373a244cc55a9b905c265d17e9ad99"
PINNED_V5 = "c2cea74cb6a984d2c3bb918246498c56cccd5c6dc5469ab84c77bc89de26aa23"
RUNTIME_V3 = [
    "azure-identity>=1.27.1",
    "boto3>=1.44.23",
    "httpx>=0.29.0",
    "jinja2>=3.1.6",
    "pydantic>=2.14.4",
    "pyyaml>=6.0.4",
    "typer>=0.29.3",
]
runner = CliRunner()


def _scoped(out: Path, **over: object) -> dict:  # type: ignore[type-arg]
    args: dict = {  # type: ignore[type-arg]
        "workflows": FIX / "workflows",
        "runs": sc.load_runs([FIX / "runs.json"]),
        "inventory": sc.read_inventory(FIX / "inventory.yaml"),
        "trusts": sc.read_trusts(FIX / "trusts.json"),
        "lockfiles": FIX / "lockfiles",
    }
    args.update(over)
    data: dict = sc.scope(sc.read_ioc(FIX / "ioc.yaml"), **args)  # type: ignore[type-arg]
    sc.write(data, out)
    return data


def _planned(out: Path) -> dict:  # type: ignore[type-arg]
    _scoped(out)
    p: dict = op.make(  # type: ignore[type-arg]
        op.read_exposure(out),
        inventory=sc.read_inventory(FIX / "inventory.yaml"),
        reach=op.read_reach(FIX / "reach.yaml"),
    )
    op.write(p, out)
    return p


# -- Read-only ----------------------------------------------------------------------------------


def test_no_new_operation_on_the_allowlists() -> None:
    names = (
        "ALLOWED_AWS_OPS",
        "WRITE_AWS_OPS",
        "CONTAIN_READ_AWS_OPS",
        "CONTAIN_ROLE_OPS",
        "REFLEX_POLICY_NAMES",
    )
    pinned = {n: sorted(getattr(safety, n)) for n in names}
    digest = hashlib.sha256(json.dumps(pinned, sort_keys=True).encode()).hexdigest()
    assert digest == ALLOWLISTS_V1


def test_nothing_under_outbreak_can_reach_a_cloud() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "safety", "subprocess"}
    files = sorted(OUTBREAK.rglob("*.py"))
    assert {p.name for p in files} >= {"scope.py", "plan.py", "mode.py"}
    for path in files:
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)


def test_no_new_runtime_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert project["dependencies"] == RUNTIME_V3


# -- Scope --------------------------------------------------------------------------------------


def test_every_labelled_confirmed_exposure_is_found(tmp_path: Path) -> None:
    truth = json.loads((FIX / "ground_truth.json").read_text("utf-8"))
    got = {e["credential"]: e["grade"] for e in _scoped(tmp_path)["exposures"]}
    confirmed = {k for k, g in truth["exposed"].items() if g == "confirmed"}
    assert confirmed
    for key in confirmed:
        assert got.get(key) == "confirmed", key
    for key in truth["not_exposed"]:  # web is pinned to a good commit; old ran before
        assert key not in got, key


# -- Order --------------------------------------------------------------------------------------


def test_react_v5_is_never_re_stolen_in_a_published_race() -> None:
    results = json.loads(RESULTS5.read_text("utf-8"))
    v5 = [r for r in results["races"] if r["contender"] == "react-v5"]
    assert len(v5) == len(results["seeds"]) == 10
    assert all(r["re_stolen"] == 0 for r in v5)
    assert results["gate"]["re_stolen"] == 0


def test_a_reader_is_never_planned_after_what_it_reads(tmp_path: Path) -> None:
    p = _planned(tmp_path)
    wave = {c["credential"]: w["wave"] for w in p["waves"] for c in w["credentials"]}
    for w in p["waves"]:
        for c in w["credentials"]:
            for r in c["reads"]:
                assert wave[c["credential"]] <= wave[r["credential"]]


# -- Proof --------------------------------------------------------------------------------------


def test_status_exits_9_while_anything_lacks_a_proof_or_a_mark(tmp_path: Path) -> None:
    p = _planned(tmp_path)
    order = [c["credential"] for w in p["waves"] for c in w["credentials"]]
    now = datetime(2026, 3, 16, 9, tzinfo=UTC)
    for cred in order:
        r = runner.invoke(app, ["outbreak", "status", "--dir", str(tmp_path)])
        assert r.exit_code == 9, cred
        op.mark(tmp_path, cred, "rotated", now, out_of_order=False)
    r = runner.invoke(app, ["outbreak", "status", "--dir", str(tmp_path)])
    assert r.exit_code == 0, r.output


# -- Bounded ------------------------------------------------------------------------------------


def test_outbreak_mode_is_bounded(tmp_path: Path) -> None:
    _planned(tmp_path / "ob")
    state = tmp_path / "state"
    now = datetime(2026, 3, 16, 9, tzinfo=UTC)
    for bad in ("49h", "0m"):
        r = runner.invoke(
            app,
            ["outbreak", "declare", str(tmp_path / "ob"), "--state", str(state), "--reason", "x",
             "--expires", bad],
        )  # fmt: skip
        assert r.exit_code == 1
    d = mode.declare(tmp_path / "ob", state, span=timedelta(hours=48), reason="advisory", now=now)
    assert d.expires_at - d.declared_at == timedelta(hours=48)
    assert mode.active(state, now + timedelta(hours=48)) is None
    assert d.listed("AKIA000000099EXAMPLE") is None
    assert d.listed("AKIA000000051EXAMPLE") is not None
    ops = [json.loads(x)["op"] for x in (state / mode.LEDGER).read_text("utf-8").splitlines()]
    assert ops == ["outbreak_declare"]
    src = (ROOT / "src" / "reflex_responder").rglob("*.py")
    callers = {p.name for p in src if re.search(r"\bmode\.(declare|end)\(", p.read_text("utf-8"))}
    assert callers == {"cli.py"}


# -- Honest -------------------------------------------------------------------------------------


def test_missing_inputs_are_gaps_and_possible_stays_possible(tmp_path: Path) -> None:
    data = _scoped(tmp_path, inventory=None, trusts=None, lockfiles=None)
    assert len(data["gaps"]) >= 3
    p = _planned(tmp_path / "full")
    exposure = {
        e["credential"]: e["grade"] for e in op.read_exposure(tmp_path / "full")["exposures"]
    }
    for w in p["waves"]:
        for c in w["credentials"]:
            if exposure.get(c["credential"]) == "possible":
                assert c["grade"] == "possible", c["credential"]
    r = runner.invoke(app, ["outbreak", "plan", "--dir", str(tmp_path / "full")])
    assert "Gap: no reach file" in r.output


def test_outbreak_races_and_pages_say_simulated(tmp_path: Path) -> None:
    (tmp_path / "race").mkdir()
    (tmp_path / "race" / ro.RACE_FILE).write_text(
        json.dumps(ro.record(111, "react-v5")), encoding="utf-8"
    )
    assert build(tmp_path / "race")["simulated"] is True
    md = (ROOT / "docs" / "results-v5.0.md").read_text("utf-8")
    assert "**Simulated. Never run against a real account.**" in md
    build_site(tmp_path / "site", ROOT / "docs" / "results-v3.0.json", RESULTS5)
    for page in (tmp_path / "site").rglob("*.html"):
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_to_v3_results_still_reproduce_and_v5_is_pinned() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3
    assert ro.pinned_hash() == PINNED_V5


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
    assert "claude" not in text.lower()
