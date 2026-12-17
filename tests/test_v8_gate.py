"""The v8.0 release gate (BUILD_PLAN 28.6): Sessions finds what a phished person handed over,
alerts on the phished sign-in and what follows it, evicts in an order that holds and proves it
from the logs after, checks that device code sign-in is blocked, and nothing earlier moved. Fake
people, fake IDs and documentation values throughout."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder import safety
from reflex_responder.console.bundle import build
from reflex_responder.console.site import build as build_site
from reflex_responder.race import agents as ra
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race import outbreak as ro
from reflex_responder.race import sessions as rs
from reflex_responder.race import vendor as rv
from reflex_responder.sense import detectors as d
from reflex_responder.sense.run import detect, run
from reflex_responder.sessions import check as sc
from reflex_responder.sessions import evict as ev
from reflex_responder.sessions import scope as ss
from reflex_responder.sessions import signins as si
from tests.test_v7_gate import (
    ALLOWLISTS_V1,
    PINNED_V1,
    PINNED_V2,
    PINNED_V3,
    PINNED_V5,
    PINNED_V6,
    PINNED_V7,
    test_no_new_runtime_dependency,
)

ROOT = Path(__file__).resolve().parents[1]
SESSIONS = ROOT / "src" / "reflex_responder" / "sessions"
FIX = ROOT / "fixtures" / "sessions" / "example"
BENIGN = ROOT / "fixtures" / "sessions" / "benign"
NOTES = ROOT / "docs" / "release-notes" / "v8.0.0.md"
RESULTS8 = ROOT / "docs" / "results-v8.0.json"
PINNED_V8 = "c99e324abb91ac3411af890ea9b4c14db44168e401f10ba1d5f2c64dbb02f9a6"
LOGS = [
    FIX / "entra-signins.json",
    FIX / "entra-audit.json",
    FIX / "github-audit.jsonl",
    FIX / "identity-center.cloudtrail.json",
]
SINCE = datetime(2026, 11, 20, tzinfo=UTC)
DONE = datetime(2026, 11, 26, 10, tzinfo=UTC)


def _scope(*, incident: bool = True) -> dict[str, Any]:
    return ss.scope(
        si.load(LOGS),
        people=ss.read_people(FIX / "users.json"),
        incident=ss.read_incident(FIX / "incident.yaml") if incident else None,
    )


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


def test_nothing_under_sessions_can_reach_a_cloud_or_run_a_process() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "safety", "subprocess", "multiprocessing"}
    files = sorted(SESSIONS.rglob("*.py"))
    assert {p.name for p in files} >= {"signins.py", "scope.py", "evict.py", "check.py"}
    for path in [*files, ROOT / "src" / "reflex_responder" / "race" / "sessions.py"]:
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not set(name.split(".")) & banned, (path.name, name)
            if isinstance(node, ast.Attribute):  # os.system, os.popen, os.exec*, os.spawn*
                assert node.attr not in {"system", "popen", "startfile"}, (path.name, node.attr)
                assert not node.attr.startswith(("exec", "spawn")), (path.name, node.attr)


def test_still_no_new_runtime_dependency() -> None:
    test_no_new_runtime_dependency()


def test_the_evict_asks_are_tier_2_and_unverified() -> None:
    from reflex_responder.catalogs import containment_actions

    actions = containment_actions()
    for name in ("entra.evict_person", "github.evict_person"):
        assert actions[name].tier == 2, name
        assert actions[name].verified is False, name


# -- Scope --------------------------------------------------------------------------------------


def test_every_labelled_holding_is_found_at_its_grade() -> None:
    truth = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
    got = {p["person"]: p for p in _scope()["people"]}
    assert set(got) == set(truth["people"])
    for person, want in truth["people"].items():
        assert got[person]["grade"] == want["grade"], person
        assert {h["id"]: h["grade"] for h in got[person]["holds"]} == want["holds"], person


def test_nothing_is_confirmed_without_an_incident() -> None:
    data = _scope(incident=False)
    grades = {h["grade"] for p in data["people"] for h in p["holds"]}
    assert "confirmed" not in grades


def test_a_missing_source_is_a_gap() -> None:
    data = ss.scope(si.load(LOGS[:1]), people=ss.read_people(FIX / "users.json"))
    gaps = " ".join(data["gaps"])
    for source in ("Entra audit", "GitHub audit", "IAM Identity Center"):
        assert source in gaps, source


# -- Signals ------------------------------------------------------------------------------------


def test_fixtures_raise_both_and_benign_corpora_raise_neither() -> None:
    links = {"alice-dev": "alice@example.com", "bob-dev": "bob@example.com"}
    got = detect(run(LOGS[:3], window=timedelta(days=7), since=SINCE), links=links)
    assert {d.PHISHED_SIGNIN, d.PERSON_FOOTHOLD} <= {s.detector for s in got}
    people = sorted(p for p in BENIGN.iterdir() if p.name.startswith("people."))
    plinks = {p.github: p.name for p in ss.read_people(BENIGN / "users.json").people if p.github}
    corpus = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
    for paths, ln in ((people, plinks), (corpus, links)):
        quiet = detect(run(paths, window=timedelta(days=7), since=SINCE), links=ln)
        assert not {s.detector for s in quiet} & {d.PHISHED_SIGNIN, d.PERSON_FOOTHOLD}


# -- Evict --------------------------------------------------------------------------------------


@pytest.fixture
def plan(tmp_path: Path) -> Path:
    data = _scope()
    ss.write(data, tmp_path)
    ev.write(ev.plan(data), tmp_path)
    return tmp_path


def test_no_step_can_be_marked_before_an_earlier_one(plan: Path) -> None:
    steps = ev.read(plan)["steps"]
    for s in steps:
        earlier = [
            x
            for x in steps
            if (x["person"], x["provider"]) == (s["person"], s["provider"])
            and int(x["id"]) < int(s["id"])
        ]
        if earlier:
            with pytest.raises(ValueError, match="still open"):
                ev.mark(plan, s["id"], "out of order (fake)", DONE)


def test_a_reuse_after_eviction_reopens_and_a_missing_log_is_a_gap(
    plan: Path, tmp_path: Path
) -> None:
    from tests.test_sessions_evict import _after, _signin

    for s in ev.read(plan)["steps"]:
        ev.mark(plan, s["id"], "done (fake)", DONE + timedelta(minutes=int(s["id"])))
    late = _signin("2026-11-27T09:00:00Z", "203.0.113.50", device="fake-device-0a1b")
    s = ev.status(plan, si.load(_after(tmp_path, [late])), ss.read_people(FIX / "users.json"))
    assert not s["over"]
    assert s["reopened"]
    s = ev.status(plan, si.load([]))
    assert not s["over"]
    assert s["gaps"]


# -- Check --------------------------------------------------------------------------------------


def test_check_fails_before_and_passes_after() -> None:
    assert not sc.check(sc.read(FIX / "ca-policies.json")).ok
    assert sc.check(sc.read(FIX / "ca-policies-fixed.json")).ok


# -- Honest -------------------------------------------------------------------------------------


def test_uses_after_a_reset_and_alerts_on_real_users_are_published() -> None:
    published = json.loads(RESULTS8.read_text("utf-8"))
    g = published["gate"]
    md = (ROOT / "docs" / "results-v8.0.md").read_text("utf-8")
    assert "Uses after a password reset" in md
    assert f"{g['react-v8']['uses_after_reset']} uses after a reset" in md
    assert g["react-v8"]["false_alerts"] > 0
    assert f"{g['react-v8']['false_alerts']} alerts were on people" in md
    assert "## Where v8.0 still loses" in md


def test_session_races_and_pages_say_simulated(tmp_path: Path) -> None:
    (tmp_path / "race").mkdir()
    (tmp_path / "race" / rs.RACE_FILE).write_text(
        json.dumps(rs.record(111, "react-v8")), encoding="utf-8"
    )
    assert build(tmp_path / "race")["simulated"] is True
    md = (ROOT / "docs" / "results-v8.0.md").read_text("utf-8")
    assert "**Simulated. Never run against a real account.**" in md
    build_site(
        tmp_path / "site",
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        ROOT / "docs" / "results-v6.0.json",
        ROOT / "docs" / "results-v7.0.json",
        RESULTS8,
    )
    for page in (tmp_path / "site").rglob("*.html"):
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_to_v7_results_still_reproduce_and_v8_is_pinned() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3
    assert ro.pinned_hash() == PINNED_V5
    assert rv.pinned_hash() == PINNED_V6
    assert ra.pinned_hash() == PINNED_V7
    assert rs.pinned_hash() == PINNED_V8


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
    assert "claude" not in text.lower()
