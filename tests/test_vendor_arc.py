"""Arc's Vendor view and the showroom's vendor race (BUILD_PLAN 26.5 F6). Simulated races,
fake grants, every string treated as hostile."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.console.bundle import build
from reflex_responder.console.server import export, static
from reflex_responder.console.site import build as build_site
from reflex_responder.console.site import vendor_board
from reflex_responder.race import vendor as rv
from reflex_responder.vendor import grants as vg
from reflex_responder.vendor import hunt as vh
from reflex_responder.vendor import loot as vl
from reflex_responder.vendor import scope as vs

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "vendor" / "example"
RESULTS6 = ROOT / "docs" / "results-v6.0.json"
TENANT = "00000000-0000-4000-8000-00000000a000"


@pytest.fixture(scope="module")
def race_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("vr") / "race"
    out.mkdir()
    (out / rv.RACE_FILE).write_text(json.dumps(rv.record(111, "react-v6")), encoding="utf-8")
    return out


def _files(out: Path, *, hunt: bool = True, loot: bool = True) -> Path:
    adv = vs.read_advisory(FIX / "advisory.yaml")
    inv = vg.inventory(
        entra=FIX / "entra",
        tenant=TENANT,
        github=FIX / "github-installations.json",
        salesforce=FIX / "salesforce-oauth.json",
        now=adv.window.end,
    )
    vg.write(inv, out)
    if hunt:
        vh.write(vh.hunt(adv, [FIX / "eventlog" / "ApiTotalUsage.csv"]), out)
    if loot:
        vl.write(vl.scan(FIX / "export", "salesforce"), out)
    return out


def test_a_vendor_race_bundles_into_the_vendor_view(race_dir: Path) -> None:
    b = build(race_dir)
    assert b["simulated"] is True
    assert b["title"] == "Vendor race: react-v6, seed 111"
    v = b["vendor"]
    assert v["source"] == "race"
    assert v["outcome"]["still_working"] == []
    assert {g["id"] for g in v["grants"]} >= {"salesforce"}
    assert all(g["blocked"] for g in v["grants"])
    assert [a["stage"] for a in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert all(a["grade"] == "confirmed" for a in b["arc"])
    assert b["outbreak"] is None


def test_a_race_that_never_ends_says_so(tmp_path: Path) -> None:
    (tmp_path / rv.RACE_FILE).write_text(json.dumps(rv.record(111, "manual")), encoding="utf-8")
    b = build(tmp_path)
    assert b["vendor"]["outcome"]["minutes_to_all_dead"] is None
    dark = b["arc"][-1]
    assert (dark["grade"], dark["note"]) == ("unknown", "Something still worked at the end.")


def test_vendor_files_bundle_with_their_gaps(tmp_path: Path) -> None:
    b = build(_files(tmp_path / "vendor"))
    assert b["simulated"] is False
    assert b["title"] == "Third party: Example Chat OAuth tokens stolen (fake)"
    v = b["vendor"]
    assert len(v["grants"]) == 10
    assert v["microsoft_apps"] == 1
    assert [(h["credential"], h["grade"]) for h in v["hits"]] == [
        ("salesforce-app:0H4000000000001AAA", "confirmed")
    ]
    assert [(x["shown"], x["grade"]) for x in v["loot"]] == [("AKIA…MPLE", "confirmed")]
    assert "no entra log was given: matches there are unknown, not absent" in v["gaps"]
    reach = {g["name"]: g["reach"] for g in v["grants"]}
    assert reach["Paper Forms Connector"] == "admin"


def test_a_missing_step_is_a_gap(tmp_path: Path) -> None:
    v = build(_files(tmp_path / "vendor", hunt=False, loot=False))["vendor"]
    assert "No hunt.json: run reflex vendor hunt on your logs with the advisory." in v["gaps"]
    assert "No loot.jsonl: run reflex vendor loot on an export of what was taken." in v["gaps"]


def test_a_folder_without_a_vendor_gains_no_gaps(tmp_path: Path) -> None:
    b = build(tmp_path)
    assert b["vendor"] is None
    assert "grants" not in b["not_read"]


def test_hostile_text_in_vendor_files_stays_inert(tmp_path: Path) -> None:
    out = _files(tmp_path / "vendor")
    data = json.loads((out / "grants.json").read_text("utf-8"))
    data["grants"][0]["name"] = "<script>alert(1)</script>‮ javascript:alert(2)"
    data["grants"][0]["risks"] = ["<img src=x onerror=alert(3)>"]
    (out / "grants.json").write_text(json.dumps(data), encoding="utf-8")
    b = build(out)
    text = json.dumps(b, ensure_ascii=False)
    assert "‮" not in text
    assert "javascript:" not in text
    page = export(out)
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert page.count("<script") == 2  # the JSON data block and the app


def test_no_secret_reaches_the_page(tmp_path: Path) -> None:
    out = _files(tmp_path / "vendor")
    page = export(out)
    assert "500000000000071AAA" in page  # where it was found
    assert "bucket fake-exports" not in page  # record text never leaves loot


def test_the_view_is_there_and_the_page_stays_small(race_dir: Path) -> None:
    script = static("app.js").decode("utf-8")
    assert 'id: "vendor", key: "8"' in script
    assert "viewVendor" in script
    assert "innerHTML" not in script
    page = export(race_dir)
    assert len(page.encode("utf-8")) < 150_000
    assert "Vendor race: react-v6, seed 111" in page


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build_site(
        out,
        ROOT / "docs" / "results-v3.0.json",
        ROOT / "docs" / "results-v5.0.json",
        RESULTS6,
    )
    return out


def test_the_showroom_has_the_vendor_race(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "The vendor race (v6.0)" in home
    assert "The outbreak race (v5.0)" in home
    for c in rv.CONTENDERS:
        page = site / "races" / f"vendor-{c}.html"
        assert page.exists()
        assert f'href="races/vendor-{c}.html"' in home
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I)
        assert len(text.encode("utf-8")) < 150_000
        assert 'data-home="../index.html"' in text
    assert "<script" not in home


def test_the_vendor_scoreboard_matches_the_published_results() -> None:
    results: dict[str, Any] = json.loads(RESULTS6.read_text("utf-8"))
    rows = {r["contender"]: r for r in vendor_board(results)}
    assert rows["react-v6"]["not_over"] == 0
    assert rows["react-v6"]["still_working"] == 0
    assert rows["react-v6"]["loot_used"] == results["gate"]["loot_used"]
    assert rows["manual"]["all_dead_hours"] is None
    assert rows["react-v5"]["all_dead_hours"] is None  # 9 of 10 never ended: not a median


def test_the_build_script_includes_the_vendor_race() -> None:
    script = (ROOT / "scripts" / "build_site.py").read_text("utf-8")
    assert "results-v6.0.json" in script
