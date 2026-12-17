"""The showroom (BUILD_PLAN 24.2): built from published, simulated results, self-contained,
honest on every page, and deployed by a pinned workflow from main only."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest

from reflex_responder.console.server import export
from reflex_responder.console.site import REPO, build, scoreboard
from reflex_responder.race.engine import Settings, run
from reflex_responder.race.scenarios import ADVERSARIES

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "docs" / "results-v3.0.json"


@pytest.fixture(scope="module")
def site(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site")
    build(out, RESULTS, first_path=ROOT / "docs" / "results-v1.0.json")
    return out


def pages(site: Path) -> list[Path]:
    return sorted(site.rglob("*.html"))


def test_it_builds_a_home_and_a_race_per_adversary_and_contender(site: Path) -> None:
    names = {p.relative_to(site).as_posix() for p in pages(site)}
    assert "index.html" in names
    for adversary in ADVERSARIES:
        assert f"races/{adversary}-react-v3.html" in names
        assert f"races/{adversary}-react-v2.html" in names
    assert (site / ".nojekyll").exists()


def test_every_page_says_simulated(site: Path) -> None:
    for page in pages(site):
        text = page.read_text("utf-8")
        assert re.search(r"simulated", text, re.I), page.name


def test_home_links_resolve_and_go_nowhere_else(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    for href in re.findall(r'href="([^"]+)"', home):
        if href.startswith("data:"):
            continue
        if href.startswith("#"):  # an in-page anchor must name an id on the page
            assert f'id="{href[1:]}"' in home, href
            continue
        if href.startswith("https://"):
            assert href.startswith(REPO), href
            continue
        assert (site / href).exists(), href
    assert "<script" not in home


def test_nothing_loads_from_elsewhere(site: Path) -> None:
    for page in pages(site):
        text = page.read_text("utf-8")
        for tag in re.findall(r"<(?:script|link|img|iframe)[^>]*>", text):
            assert not re.search(r"(src|href)=\"https?:", tag), (page.name, tag)
        assert "@import" not in text
        assert not re.search(r"url\(\s*['\"]?https?:", text)


def test_home_csp_allows_its_one_style_by_hash(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', home)
    assert csp
    assert "default-src 'none'" in csp.group(1)
    assert "script-src" not in csp.group(1)  # no script at all
    styles = re.findall(r"<style>(.*?)</style>", home, re.S)
    assert len(styles) == 1
    digest = base64.b64encode(hashlib.sha256(styles[0].encode()).digest()).decode()
    assert f"'sha256-{digest}'" in csp.group(1)


def test_race_pages_link_home_and_carry_the_bundle(site: Path) -> None:
    page = (site / "races" / "flooder-react-v3.html").read_text("utf-8")
    assert 'data-home="../index.html"' in page
    assert '<script type="application/json" id="bundle">' in page
    assert "Race: flooder against react-v3, seed 111" in page


def test_scoreboard_matches_the_published_results() -> None:
    rows = {r["adversary"]: r for r in scoreboard(json.loads(RESULTS.read_text("utf-8")))}
    assert set(rows) == set(ADVERSARIES)
    assert rows["framer"]["react-v2"]["framed"] == 40
    assert rows["framer"]["react-v3"]["framed"] == 0
    assert rows["flooder"]["react-v2"]["contained"] == 0
    assert rows["flooder"]["react-v3"]["contained"] == 20
    for name in ("camouflage", "blinder"):
        assert rows[name]["react-v2"]["alerted"] == 0
        assert rows[name]["react-v3"]["alerted"] == 20


def test_home_says_what_it_does_not_do(site: Path) -> None:
    home = (site / "index.html").read_text("utf-8")
    assert "never been run against a real account" in home
    assert "Live: not measured" in home
    assert re.search(r"The attacker still reaches its\s+objective in \d+ of", home)


@pytest.mark.parametrize("home", ["//evil.example", "https://evil.example/", "a b", "../x?y"])
def test_export_refuses_a_home_that_is_not_a_relative_path(tmp_path: Path, home: str) -> None:
    run(Settings(seed=7, attacker="flooder", contender="react-v3"), tmp_path / "race")
    with pytest.raises(ValueError, match="relative path"):
        export(tmp_path / "race", home=home)


def test_pages_workflow_is_pinned_and_deploys_from_main_only() -> None:
    text = (ROOT / ".github" / "workflows" / "pages.yml").read_text("utf-8")
    for line in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", line), line
    assert "branches: [main]" in text
    assert "pull_request" not in text
    assert re.search(r"^permissions:\n  contents: read$", text, re.M)
    assert "pages: write" in text
    assert "scripts/build_site.py" in text
    assert "needs.check.outputs.enabled == 'true'" in text  # off until the owner turns it on


def test_home_leads_with_the_published_finding(site: Path) -> None:
    from reflex_responder.console.site import first_race

    home = (site / "index.html").read_text("utf-8")
    first = first_race(json.loads((ROOT / "docs" / "results-v1.0.json").read_text("utf-8")))
    assert first["horizon"][0] == 21600  # unopposed: the whole six-hour race
    assert first["exposed"][0] < first["horizon"][0] / 4
    assert "How long the attacker kept working access" in home
    assert "Reflex shortens the hours, not the first minute" in home  # the loss, beside the win
    assert 'style="' not in home  # the CSP allows one stylesheet by hash, no inline styles
