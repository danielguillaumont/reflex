"""T4, the replay and the v1.0 gate (BUILD_PLAN 21.7) that T1 to T3 don't already cover."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.race import replay
from reflex_responder.race.attack import SPEEDS
from reflex_responder.race.engine import CONTENDERS, RACE_FILE, Settings, run
from reflex_responder.race.scenarios import PROFILES

ROOT = Path(__file__).resolve().parents[1]
RACE_DOC = ROOT / "docs" / "race.md"
NOTES = ROOT / "docs" / "release-notes" / "v1.0.0.md"


@pytest.fixture(scope="module")
def showcase(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    folder = tmp_path_factory.mktemp("showcase")
    result = run(Settings(seed=111, attacker="aws-smash", contender="react-15m"), folder)
    result["_folder"] = str(folder)
    return result


def _page(result: dict[str, Any]) -> str:
    return (Path(result["_folder"]) / replay.REPLAY_FILE).read_text(encoding="utf-8")


# -- The page ----------------------------------------------------------------------------------


def test_every_race_writes_its_replay(showcase: dict[str, Any]) -> None:
    folder = Path(showcase["_folder"])
    assert (folder / RACE_FILE).is_file()
    assert _page(showcase).startswith("<!DOCTYPE html>")


def test_the_replay_loads_nothing_from_anywhere(showcase: dict[str, Any]) -> None:
    page = _page(showcase)
    assert "default-src 'none'" in page
    # The SVG namespace is a name, never fetched.
    assert not re.search(r"https?://", page.replace('"http://www.w3.org/2000/svg"', ""))
    assert not re.search(r"<(link|img|iframe|object|embed)\b", page)
    assert not re.search(r"""\ssrc\s*=""", page)
    assert "fetch(" not in page
    assert "XMLHttpRequest" not in page


def test_the_replay_carries_the_race_it_shows(showcase: dict[str, Any]) -> None:
    page = _page(showcase)
    m = re.search(r'<script type="application/json" id="race">(.*?)</script>', page, re.S)
    assert m
    embedded = json.loads(m.group(1))
    on_disk = json.loads((Path(showcase["_folder"]) / RACE_FILE).read_text(encoding="utf-8"))
    assert embedded == on_disk


def test_the_replay_escapes_what_it_shows() -> None:
    result = json.loads(json.dumps(_minimal_result()))
    result["reflex"].append(
        {
            "credential": "x",
            "detail": "</script><script>alert(1)</script>",
            "t": result["t0"],
            "what": "alert",
        }
    )
    result["settings"]["contender"] = "<b>react</b>"
    page = replay.render(result)
    assert "</script><script>alert(1)" not in page
    assert "<b>react</b>" not in page
    assert page.count("</script>") == 2


def test_the_replay_says_it_is_simulated(showcase: dict[str, Any]) -> None:
    page = _page(showcase)
    assert "Simulated" in page
    assert "no real account" in page


def _minimal_result() -> dict[str, Any]:
    return run_quiet(Settings(seed=1))


def run_quiet(settings: Settings) -> dict[str, Any]:
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        return run(settings, Path(d))


# -- The showcase (21.7): reported as measured -----------------------------------------------


def test_the_showcase_shows_the_key_going_dark(showcase: dict[str, Any]) -> None:
    leaked = next(c for c in replay.credentials(showcase) if c["origin"] == "leaked")
    assert not leaked["still_works"]
    assert leaked["first_refused"] is not None
    applied = [n for n in showcase["reflex"] if n["what"] == "applied"]
    assert [(n["detail"], n["credential"]) for n in applied] == [
        ("aws.deactivate_access_key", showcase["leaked"])
    ]
    assert "first refused at" in _page(showcase)


def test_the_showcase_lists_what_the_attacker_got_first(showcase: dict[str, Any]) -> None:
    cutoff = showcase["outcome"]["seconds_to_contain"]
    got = replay.got_first(showcase)
    assert sum(n for _, _, n in got) == sum(
        1
        for s in showcase["attacker"]["steps"]
        if s["ok"] and replay._at(showcase, s["t"]) < cutoff
    )
    page = _page(showcase)
    assert "What the attacker got before containment took effect (19m00s)" in page
    for _, op, _ in got:
        assert op in page


def test_the_showcase_in_the_docs_is_what_the_race_measures(showcase: dict[str, Any]) -> None:
    o = showcase["outcome"]
    doc = RACE_DOC.read_text(encoding="utf-8")
    section = doc[doc.index("## The showcase") : doc.index("## What the race found")]
    clock = replay._clock
    assert f"| {clock(o['seconds_to_alert'])} | Reflex alerts" in section
    assert f"| {clock(o['seconds_to_contain'])} | The 15 minute ratify window ends" in section
    assert f"| {clock(o['seconds_to_objective'])} | Objective" in section
    assert f"It made {o['objective_calls']} objective calls in all." in section
    leaked = next(c for c in replay.credentials(showcase) if c["origin"] == "leaked")
    assert f"| {clock(leaked['first_refused'])} | The leaked key is refused" in section
    got = {(stage, op): n for stage, op, n in replay.got_first(showcase)}
    recon = sum(n for (stage, _), n in got.items() if stage == "recon")
    assert f"the attacker made {recon} recon calls" in section
    assert f"{got[('objective', 'secretsmanager:GetSecretValue')]} `GetSecretValue`" in section
    assert o["winner"] == "attacker"
    assert "**The attacker wins:**" in section


# -- Secret hygiene (21.7): the race holds no real or working secret ---------------------------

# What a working secret looks like: an AWS secret access key, a GitHub token, an Entra secret
# value (keyIds are GUIDs and are fine).
SECRET_SHAPES = [
    re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{31,34}"),
]


@pytest.mark.parametrize("attacker", sorted(PROFILES))
def test_no_race_output_holds_anything_shaped_like_a_secret(attacker: str, tmp_path: Path) -> None:
    for speed in SPEEDS:
        folder = tmp_path / speed
        run(Settings(seed=111, attacker=attacker, speed=speed, contender="react-oncall"), folder)
        for path in folder.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                for shape in SECRET_SHAPES:
                    assert not shape.search(text), (path.name, shape.pattern)


def test_every_contender_is_documented() -> None:
    doc = RACE_DOC.read_text(encoding="utf-8")
    for contender in CONTENDERS:
        assert f"| `{contender}` |" in doc


# -- Live (21.7): not measured, and the notes say so -------------------------------------------


def test_the_release_notes_say_the_race_is_simulated() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    assert "Simulated" in notes
    assert "never been run against a real account" in notes
    assert "Live" in notes
