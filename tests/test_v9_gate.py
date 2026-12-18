"""The v9.0 release gate (BUILD_PLAN 29.6): Trust maps what GitHub can mint into, raises on a
subject a role never saw and a token traded off the runners, closes a trust in the order that
holds and proves it, and nothing earlier moved. Fake roles, fake repositories and documentation
values throughout."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder import safety
from reflex_responder.console.bundle import build
from reflex_responder.console.site import build as build_site
from reflex_responder.corpus.generate import START, generate
from reflex_responder.race import agents as ra
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race import outbreak as ro
from reflex_responder.race import sessions as rs
from reflex_responder.race import trust as rt
from reflex_responder.race import vendor as rv
from reflex_responder.sense import detectors as d
from reflex_responder.sense.run import detect, run
from reflex_responder.trust import close as tc
from reflex_responder.trust import exchanges as tx
from reflex_responder.trust import github as gh
from reflex_responder.trust import map as tm
from reflex_responder.trust.oidc import OidcConfig
from reflex_responder.trust.oidc import load as load_oidc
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
from tests.test_v8_gate import PINNED_V8

ROOT = Path(__file__).resolve().parents[1]
TRUST = ROOT / "src" / "reflex_responder" / "trust"
EX = ROOT / "fixtures" / "trust" / "example"
NARROWED = ROOT / "fixtures" / "trust" / "narrowed"
SIG = ROOT / "fixtures" / "trust" / "signals"
NOTES = ROOT / "docs" / "release-notes" / "v9.0.0.md"
RESULTS9 = ROOT / "docs" / "results-v9.0.json"
PINNED_V9 = "3f0fb5fd7c82d9a854760caf09469c54b98366f03b72eef91c050a8fcbb5355f"
SIGNALS = {d.NEW_SUBJECT, d.OFF_RUNNERS}
DONE = datetime(2026, 12, 9, tzinfo=UTC)


def _load(name: str, folder: Path = EX) -> Any:
    return json.loads((folder / name).read_text("utf-8"))


def _map(folder: Path = EX, *, logs: bool = True) -> dict[str, Any]:
    return tm.build(
        aws=_load("roles.json", folder),
        entra=_load("entra.json", folder),
        inventory=tm.read_inventory(EX / "repos.json"),
        exchanges=tx.load([EX / "cloudtrail.json", EX / "signins.json"]) if logs else None,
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


def test_nothing_under_trust_can_reach_a_cloud_or_run_a_process() -> None:
    banned = {"providers", "react", "sources", "boto3", "botocore", "httpx", "requests"}
    banned |= {"urllib", "socket", "http", "azure", "safety", "subprocess", "multiprocessing"}
    files = sorted(TRUST.rglob("*.py"))
    assert {p.name for p in files} >= {"github.py", "exchanges.py", "map.py", "oidc.py", "close.py"}
    for path in [*files, ROOT / "src" / "reflex_responder" / "race" / "trust.py"]:
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                # urllib.parse decodes a URL-encoded trust policy; nothing else from urllib
                if name == "urllib.parse" and path.name == "map.py":
                    continue
                assert not set(name.split(".")) & banned, (path.name, name)
            if isinstance(node, ast.Attribute):  # os.system, os.popen, os.exec*, os.spawn*
                assert node.attr not in {"system", "popen", "startfile"}, (path.name, node.attr)
                assert not node.attr.startswith(("exec", "spawn")), (path.name, node.attr)


def test_still_no_new_runtime_dependency() -> None:
    test_no_new_runtime_dependency()


def test_the_trust_ask_is_tier_2_and_unverified() -> None:
    from reflex_responder.catalogs import containment_actions

    actions = containment_actions()
    assert actions["aws.close_trust"].tier == 2
    assert actions["aws.close_trust"].verified is False
    # the revoke on RFX-S-022 is the Tier 1 action Reflex has had since v0.4
    assert actions["aws.revoke_role_sessions"].tier == 1


# -- Map ----------------------------------------------------------------------------------------


def test_every_labelled_trust_is_at_its_reach_and_flags() -> None:
    labels = _load("labels.json")
    got = {t["id"]: t for t in _map()["trusts"]}
    assert set(got) == set(labels)
    for tid, want in labels.items():
        assert (got[tid]["reach"], got[tid]["flags"]) == (want["reach"], want["flags"]), tid
        assert bool(got[tid]["fails"]) == want["fails"], tid


def test_every_printed_narrowing_only_removes_reach() -> None:
    for data in (_map(), _map(logs=False), _map(NARROWED)):
        for t in data["trusts"]:
            for subject in t["narrowed"]["subjects"]:
                assert any(
                    row["pattern"] is None or gh.allows(row["pattern"], subject)
                    for row in t["subjects"]
                ), (t["id"], subject)
                assert gh.reach(subject) == gh.EXACT
                assert not gh.is_pull_request(subject)


def test_the_narrowed_fixtures_pass_the_check() -> None:
    assert not any(t["fails"] for t in _map(NARROWED)["trusts"])
    assert any(t["fails"] for t in _map()["trusts"])


# -- Signals ------------------------------------------------------------------------------------


def test_fixtures_raise_both_and_a_benign_corpus_raises_neither(tmp_path: Path) -> None:
    got = detect(
        run(
            [SIG / "cloudtrail.json"],
            window=timedelta(days=1),
            since=datetime(2026, 12, 7, tzinfo=UTC),
        ),
        oidc=load_oidc(SIG / "oidc.yaml"),
    )
    assert {s.detector for s in got} >= SIGNALS
    generate(111, tmp_path, days=14)
    files = sorted((tmp_path / "cloudtrail").glob("*.json"))
    oidc = OidcConfig(
        owners=frozenset({"reflex-lab"}),
        runners=(ipaddress.ip_network("198.51.100.0/25"),),
        actions=(ipaddress.ip_network("198.51.100.128/26"),),
        has_ranges=True,
    )
    result = run(files, window=timedelta(days=7), since=START + timedelta(days=7))
    assert result.exchanges
    assert not {s.detector for s in detect(result, oidc=oidc)} & SIGNALS
    corpus = sorted((ROOT / "fixtures" / "sense" / "benign").glob("*.json"))
    quiet = detect(run(corpus, window=timedelta(days=7)), oidc=oidc)
    assert not {s.detector for s in quiet} & SIGNALS


def test_the_race_grades_with_senses_own_rule() -> None:
    source = (ROOT / "src" / "reflex_responder" / "race" / "trust.py").read_text("utf-8")
    assert "from reflex_responder.sense.detectors import subject_grade" in source
    assert "RFX-S-" not in source


# -- Close --------------------------------------------------------------------------------------


@pytest.fixture
def closing(tmp_path: Path) -> Path:
    data = _map()
    tm.write(data, tmp_path)
    tc.write(tc.plan(data, tx.load([EX / "cloudtrail.json"]), []), tmp_path)
    return tmp_path


def test_no_step_can_be_marked_before_an_earlier_one(closing: Path) -> None:
    steps = tc.read(closing)["steps"]
    assert steps
    for s in steps:
        earlier = [x for x in steps if x["trust"] == s["trust"] and int(x["id"]) < int(s["id"])]
        if earlier:
            with pytest.raises(ValueError, match="still open"):
                tc.mark(closing, s["id"], "out of order (fake)", DONE)
    for trust in {s["trust"] for s in steps}:
        kinds = [s["kind"] for s in steps if s["trust"] == trust]
        assert kinds[0] in ("narrow-trust", "remove-trust", "narrow-credential")


def test_a_re_mint_reopens_and_a_missing_log_is_a_gap(closing: Path, tmp_path: Path) -> None:
    from tests.test_trust_close import ATTACKER, exchange, trail

    for s in tc.read(closing)["steps"]:
        tc.mark(closing, s["id"], "done (fake)", DONE)
    late = trail(
        tmp_path / "late.json",
        [exchange("deploy-org", ATTACKER, "ASIATRUSTGATE0000001", DONE + timedelta(hours=1))],
    )
    s = tc.status(closing, tx.load([late]), [])
    assert not s["held"]
    assert s["reopened"]
    s = tc.status(closing, [], [])
    assert not s["held"]
    assert s["gaps"]


# -- Honest -------------------------------------------------------------------------------------


def test_mints_after_a_revoke_and_alerts_on_legitimate_deploys_are_published() -> None:
    g = json.loads(RESULTS9.read_text("utf-8"))["gate"]
    md = (ROOT / "docs" / "results-v9.0.md").read_text("utf-8")
    assert "Mints after a revoke" in md
    assert "Alerts on legitimate deploys" in md
    assert "Legitimate deploys refused" in md
    assert g["revoke"]["mints_after_revoke"] > 0
    assert g["react-v9"]["false_alerts"] > 0
    assert f"{g['react-v9']['false_alerts']} alerts in the `react-v9` races" in md
    assert f"`react-v9` refused {g['react-v9']['deploys_refused']}" in md
    assert "## Where v9.0 still loses" in md


def test_trust_races_and_pages_say_simulated(tmp_path: Path) -> None:
    (tmp_path / "race").mkdir()
    (tmp_path / "race" / rt.RACE_FILE).write_text(
        json.dumps(rt.record(111, "squat", "react-v9")), encoding="utf-8"
    )
    assert build(tmp_path / "race")["simulated"] is True
    md = (ROOT / "docs" / "results-v9.0.md").read_text("utf-8")
    assert "**Simulated. Never run against a real account.**" in md
    build_site(tmp_path / "site", ROOT / "docs" / "results-v3.0.json", trust_path=RESULTS9)
    pages = list((tmp_path / "site").rglob("*.html"))
    assert any(p.name.startswith("trust-") for p in pages)
    for page in pages:
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_to_v8_results_still_reproduce_and_v9_is_pinned() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3
    assert ro.pinned_hash() == PINNED_V5
    assert rv.pinned_hash() == PINNED_V6
    assert ra.pinned_hash() == PINNED_V7
    assert rs.pinned_hash() == PINNED_V8
    assert rt.pinned_hash() == PINNED_V9


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
    assert "claude" not in text.lower()
