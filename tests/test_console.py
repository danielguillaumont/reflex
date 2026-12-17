"""v4.0 D2: the console's bundle and server (BUILD_PLAN 24.2 and 24.4). Local only, read-only,
and every byte of log text treated as hostile. Fake credentials and documentation addresses."""

from __future__ import annotations

import http.client
import json
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.console import bundle as bundle_mod
from reflex_responder.console.bundle import SOURCES, build, dumps
from reflex_responder.console.server import Console, export, handler, static
from reflex_responder.race.engine import Settings, run

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "src" / "reflex_responder" / "console"
KEY = "AKIA" + "CONSOLE00001EXAMPLE"  # fake, labelled
HOSTILE = (
    "<script>alert(1)</script> ‮reversed‬ javascript:alert(1) "
    "https://evil.example/x </script><img src=x onerror=alert(2)> run: rm -rf ~"
)


@pytest.fixture(scope="module")
def race_folder(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("race") / "race"
    run(Settings(seed=7, attacker="flooder", contender="react-v3"), out)
    return out


def _hostile_folder(root: Path) -> Path:
    sense = root / "sense"
    sense.mkdir(parents=True)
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
        "networks": ["203.0.113.66"],
        "evidence": ["cloudtrail:us-east-1:fake"],
    }
    (sense / "alerts.jsonl").write_text(json.dumps(alert) + "\n", encoding="utf-8")
    return root


# -- The bundle ----------------------------------------------------------------------------------


def test_a_race_folder_bundles(race_folder: Path) -> None:
    b = build(race_folder)
    assert b["simulated"] is True
    assert b["race"]["settings"]["attacker"] == "flooder"
    assert b["caps"] == {"per_hour": 6, "per_day": 12, "order": "severity", "reserve_critical": 3}
    assert {e["lane"] for e in b["timeline"]} == {"attacker", "reflex"}
    assert any(e.get("d") for e in b["timeline"] if e["lane"] == "attacker")  # delivery times
    states = {n["state"] for n in b["lineage"]["nodes"]}
    assert "contained" in states
    assert "asked" in states  # the flooder's footholds
    assert [s["stage"] for s in b["arc"]] == ["leak", "first use", "alert", "contain", "dark"]
    assert "alerts" in b["not_read"]  # a race writes no alerts.jsonl: said, not hidden


def test_an_empty_folder_says_what_it_did_not_read(tmp_path: Path) -> None:
    b = build(tmp_path)
    assert b["not_read"] == list(SOURCES)
    assert all(s["grade"] == "unknown" for s in b["arc"])
    assert b["title"] == "Nothing to show yet"


def test_a_sense_folder_bundles(tmp_path: Path) -> None:
    b = build(_hostile_folder(tmp_path))
    assert b["simulated"] is False
    assert len(b["alerts"]) == 1
    arc = {s["stage"]: s for s in b["arc"]}
    assert arc["alert"]["grade"] == "confirmed"
    assert arc["leak"]["grade"] == "unknown"  # no case: the leak time is not guessed
    assert arc["contain"]["grade"] == "unknown"


def test_hostile_log_text_arrives_cleaned(tmp_path: Path) -> None:
    text = dumps(build(_hostile_folder(tmp_path)))
    assert "‮" not in text
    assert "\\u202e" not in text
    assert "https://evil" not in text
    assert "javascript:alert" not in text
    assert "evil.example" in text  # kept, as text: the operator needs to see it


def test_a_broken_file_is_reported_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "alerts.jsonl").write_text("{not json\n", encoding="utf-8")
    b = build(tmp_path)
    assert b["read"][0]["kind"] == "alerts"
    assert "error" in b["read"][0]
    assert "alerts" in b["not_read"]


# -- The server ----------------------------------------------------------------------------------


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Console]:
    from http.server import ThreadingHTTPServer

    console = Console(_hostile_folder(tmp_path))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler(console))
    console.port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield console
    httpd.shutdown()
    httpd.server_close()


def _req(
    console: Console,
    path: str,
    method: str = "GET",
    host: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", console.port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{console.port}"} | (headers or {})
    conn.putrequest(method, path, skip_host=True)
    for k, v in h.items():
        conn.putheader(k, v)
    conn.endheaders()
    r = conn.getresponse()
    body = r.read()
    conn.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def test_the_page_and_bundle_are_served_with_the_token(server: Console) -> None:
    status, headers, body = _req(server, f"/{server.token}/")
    assert status == 200
    assert b"<title>Arc" in body
    csp = headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"
    assert "access-control-allow-origin" not in headers
    status, headers, body = _req(server, f"/{server.token}/bundle.json")
    assert status == 200
    assert json.loads(body)["schema"] == bundle_mod.SCHEMA


@pytest.mark.parametrize("name", ["app.js", "style.css", "tokens.css", "mark.svg"])
def test_every_asset_needs_the_token(server: Console, name: str) -> None:
    assert _req(server, f"/{server.token}/{name}")[0] == 200
    assert _req(server, f"/{name}")[0] == 404
    assert _req(server, f"/{'x' * len(server.token)}/{name}")[0] == 404


def test_a_wrong_token_is_refused(server: Console) -> None:
    assert _req(server, "/")[0] == 404
    assert _req(server, f"/{server.token[:-1]}/bundle.json")[0] == 404


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:80", "127.0.0.1", "0.0.0.0:{port}", "127.0.0.2:{port}"]
)
def test_a_wrong_host_is_refused(server: Console, host: str) -> None:
    status, _, _ = _req(server, f"/{server.token}/bundle.json", host=host.format(port=server.port))
    assert status == 421


def test_localhost_is_a_right_host(server: Console) -> None:
    assert _req(server, f"/{server.token}/", host=f"localhost:{server.port}")[0] == 200


def test_a_cross_site_request_is_refused(server: Console) -> None:
    status, _, _ = _req(
        server, f"/{server.token}/bundle.json", headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert status == 403


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def test_only_get_and_head(server: Console, method: str) -> None:
    status, headers, _ = _req(server, f"/{server.token}/bundle.json", method=method)
    assert status == 405
    assert headers["allow"] == "GET, HEAD"
    assert _req(server, f"/{server.token}/", method="HEAD")[0] == 200


@pytest.mark.parametrize(
    "path", ["/{t}/../../etc/passwd", "/{t}/..%2f..%2fpyproject.toml", "/{t}/race.json", "/{t}//x"]
)
def test_paths_never_come_from_the_request(server: Console, path: str) -> None:
    assert _req(server, path.format(t=server.token))[0] == 404


# -- Export --------------------------------------------------------------------------------------


def test_export_is_one_inert_file(tmp_path: Path) -> None:
    page = export(_hostile_folder(tmp_path))
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert page.count("<script") == 2  # the JSON data block and the app
    assert re.search(r"script-src 'sha256-[A-Za-z0-9+/=]+'", page)
    assert not re.search(r"(src|href)=\"https?:", page)
    data = re.search(r'<script type="application/json" id="bundle">(.*?)</script>', page, re.S)
    assert data
    assert json.loads(data.group(1))["alerts"][0]["credential"] == KEY


def test_cli_export(tmp_path: Path) -> None:
    out = tmp_path / "incident.html"
    r = CliRunner().invoke(
        app, ["console", str(_hostile_folder(tmp_path / "f")), "--export", str(out)]
    )
    assert r.exit_code == 0, r.output
    assert out.read_text("utf-8").startswith("<!DOCTYPE html>")


# -- What the console can't do --------------------------------------------------------------------


def test_the_console_imports_nothing_that_can_change_a_cloud() -> None:
    for path in CONSOLE.glob("*.py"):
        text = path.read_text("utf-8")
        for name in ("react", "providers", "safety", "boto3", "httpx", "requests", "urllib"):
            assert not re.search(rf"^\s*(from|import) [\w.]*\b{name}\b", text, re.MULTILINE), (
                path.name,
                name,
            )


def test_the_script_sets_text_only_as_text() -> None:
    script = static("app.js").decode("utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                "new Function", "setAttribute(\"on", "javascript:", ".srcdoc"):  # fmt: skip
        assert bad not in script, bad


def test_the_page_loads_nothing_from_elsewhere() -> None:
    for name in ("index.html", "app.js", "style.css", "tokens.css"):
        text = static(name).decode("utf-8")
        # The SVG namespace is an identifier, never fetched.
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg\b)", text), name
        assert "@import" not in text, name
        assert "url(" not in text, name


def test_bundle_input_type() -> None:
    sample: dict[str, Any] = {"a": "x"}
    assert dumps(sample) == '{"a":"x"}'


def test_the_page_is_small_and_has_every_view() -> None:
    total = sum(
        len(static(n)) for n in ("index.html", "app.js", "style.css", "tokens.css", "mark.svg")
    )
    assert total < 150_000
    script = static("app.js").decode("utf-8")
    for view in ("arc", "timeline", "blast", "queue", "gaps", "asks", "outbreak"):
        assert f'id: "{view}"' in script
    for verb in ("undo", "veto", "approve", "done"):
        assert f'"{verb}"' in script  # actions are commands to copy, never requests
    assert "fetch(" in script
    assert script.count("fetch(") == 1  # the bundle, and nothing else
    assert "method:" not in script
