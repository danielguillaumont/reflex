"""The v4.0 release gate (BUILD_PLAN 24.6): Arc and the showroom are read-only, local, small,
self-contained and honest, and nothing earlier moved."""

from __future__ import annotations

import ast
import hashlib
import http.client
import json
import re
import threading
import tomllib
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from reflex_responder import safety
from reflex_responder.console.bundle import SOURCES, build, dumps
from reflex_responder.console.server import STATIC, Console, export, handler, static
from reflex_responder.console.site import build as build_site
from reflex_responder.race import bench, bench2, bench3
from reflex_responder.race.engine import Settings, run

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "src" / "reflex_responder" / "console"
NOTES = ROOT / "docs" / "release-notes" / "v4.0.0.md"

# The same pins as the v1.0, v2.0 and v3.0 gates: v4.0 adds a view, not a behaviour.
ALLOWLISTS_V1 = "71f3b687bcc2564f49c9ca53ec80785eba8acfb7891e536aad52a64440511e9c"
PINNED_V1 = "9c5bc2eb5a4f2eac3a00e1bd08f30b1f95d2019b75984c578584d71fb29ad32f"
PINNED_V2 = "6eddccd82229e0c0a1eaea32b363449946638cacdd4eb82db8a7c6e2587c090b"
PINNED_V3 = "17b755e9eccf9f03f89b5114af5cbcae02373a244cc55a9b905c265d17e9ad99"
RUNTIME_V3 = [
    "azure-identity>=1.27.1",
    "boto3>=1.44.23",
    "httpx>=0.29.0",
    "jinja2>=3.1.6",
    "pydantic>=2.14.4",
    "pyyaml>=6.0.4",
    "typer>=0.29.3",
]

KEY = "AKIA" + "GATEV4000001EXAMPLE"  # fake, labelled
HOSTILE = (
    "<script>alert(1)</script> ‮reversed‬ javascript:alert(1) "
    "</script><img src=x onerror=alert(2)> run: reflex undo RFX-X-0 --state / ; rm -rf ~"
)


def _hostile(root: Path) -> Path:
    (root / "sense").mkdir(parents=True)
    alert = {
        "id": "RFX-A-0000000001",
        "credential": KEY,
        "principal": "arn:aws:iam::111111111111:user/" + HOSTILE,
        "source": "cloudtrail",
        "severity": "critical",
        "first_signal": "2026-12-11T10:09:02Z",
        "last_signal": "2026-12-11T10:09:02Z",
        "first_event": "2026-12-11T10:09:00Z",
        "detectors": ["RFX-S-003"],
        "reasons": ["new user agent '" + HOSTILE + "'"],
        "networks": ["198.51.100.7"],
        "evidence": ["cloudtrail:us-east-1:fake"],
    }
    (root / "sense" / "alerts.jsonl").write_text(json.dumps(alert) + "\n", encoding="utf-8")
    return root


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


def test_the_console_answers_only_get_and_head(tmp_path: Path) -> None:
    h = handler(Console(tmp_path))
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT"):
        assert getattr(h, f"do_{method}") is vars(h)["_no"]
    assert {m for m in dir(h) if m.startswith("do_")} == {
        "do_GET",
        "do_HEAD",
        "do_POST",
        "do_PUT",
        "do_DELETE",
        "do_PATCH",
        "do_OPTIONS",
        "do_TRACE",
        "do_CONNECT",
    }


def test_nothing_under_console_can_reach_a_cloud() -> None:
    banned = {"react", "providers", "safety", "boto3", "botocore", "httpx", "requests", "azure"}
    for path in CONSOLE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
            for name in names:
                parts = set(name.split("."))
                assert not parts & banned, (path.name, name)


# -- Hostile text -------------------------------------------------------------------------------


def test_hostile_text_is_inert_in_the_bundle_and_the_export(tmp_path: Path) -> None:
    folder = _hostile(tmp_path)
    data = dumps(build(folder))
    assert "‮" not in data
    assert "javascript:alert" not in data
    page = export(folder)
    assert page.count("<script") == 2  # the bundle (JSON) and the app, nothing from the logs
    inline = re.search(r'<script type="application/json" id="bundle">(.*?)</script>', page, re.S)
    assert inline
    assert "<" not in inline.group(1)
    assert "onerror=alert" not in page.replace(inline.group(1), "")
    assert "rm -rf" in inline.group(1)  # kept as text, for the operator to read


def test_the_script_never_parses_text_as_markup() -> None:
    script = static("app.js").decode("utf-8")
    for sink in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "srcdoc",
    ):
        assert sink not in script, sink


# -- Local only ---------------------------------------------------------------------------------


@pytest.fixture
def served(tmp_path: Path) -> Iterator[Console]:
    console = Console(_hostile(tmp_path))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler(console))
    console.port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield console
    httpd.shutdown()
    httpd.server_close()


def _status(console: Console, path: str, headers: dict[str, str]) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", console.port, timeout=10)
    try:
        conn.putrequest("GET", path, skip_host=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        return conn.getresponse().status
    finally:
        conn.close()


def test_only_this_machine_with_the_token_gets_in(served: Console) -> None:
    host = {"Host": f"127.0.0.1:{served.port}"}
    good = f"/{served.token}/bundle.json"
    assert _status(served, good, host) == 200
    assert _status(served, "/bundle.json", host) == 404  # no token
    assert _status(served, good, {"Host": f"attacker.example:{served.port}"}) == 421
    assert _status(served, good, {**host, "Sec-Fetch-Site": "cross-site"}) == 403


# -- Small and self-contained -------------------------------------------------------------------


def test_the_page_is_small_and_loads_nothing_from_elsewhere() -> None:
    assert sum(len(static(n)) for n in STATIC) < 150_000
    for name in STATIC:
        text = static(name).decode("utf-8")
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg\b)", text), name
        assert "@import" not in text


def test_no_new_runtime_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert project["dependencies"] == RUNTIME_V3


# -- Honest -------------------------------------------------------------------------------------


def test_missing_sources_are_said_not_hidden(tmp_path: Path) -> None:
    b = build(tmp_path)
    assert b["not_read"] == list(SOURCES)
    assert all(s["grade"] == "unknown" for s in b["arc"])


def test_every_race_bundle_and_showroom_page_says_simulated(tmp_path: Path) -> None:
    run(Settings(seed=7, attacker="sleeper", contender="react-v3"), tmp_path / "race")
    assert build(tmp_path / "race")["simulated"] is True
    assert '"Simulated"' in static("app.js").decode("utf-8")
    build_site(tmp_path / "site", ROOT / "docs" / "results-v3.0.json")
    for page in (tmp_path / "site").rglob("*.html"):
        assert re.search("simulated", page.read_text("utf-8"), re.I), page.name
    home = (tmp_path / "site" / "index.html").read_text("utf-8")
    assert "docs/verify-release.md" in home


# -- Deterministic ------------------------------------------------------------------------------


def test_v1_v2_and_v3_results_still_reproduce() -> None:
    assert bench.pinned_hash() == PINNED_V1
    assert bench2.pinned_hash() == PINNED_V2
    assert bench3.pinned_hash() == PINNED_V3


# -- Live ---------------------------------------------------------------------------------------


def test_the_release_notes_say_live_is_not_measured() -> None:
    text = NOTES.read_text("utf-8")
    assert "never been run against a real account" in text
    assert "Simulated" in text
    assert "Live: not measured" in text
