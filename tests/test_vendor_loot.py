"""v6.0 F4: the credentials in what was taken (BUILD_PLAN 26.2 goal 4, 26.4). Every credential
here is a fake built at test time; no output may hold one of their values."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_SIGNALS, app
from reflex_responder.intake import fingerprint, github_hashed_token
from reflex_responder.outbreak import plan as op
from reflex_responder.sanitize import UnsafeFixture
from reflex_responder.sense.inputs import load_leaks
from reflex_responder.vendor import grants as vg
from reflex_responder.vendor import loot as vl
from reflex_responder.vendor import scope as vs
from tests import fakes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "vendor" / "example"
runner = CliRunner()

GH = fakes.github_classic(41)
KEY_ID = fakes.aws_key_id(42)
AWS_SECRET = fakes.aws_secret(43)
ENTRA = fakes.entra_secret(44)
NPM = "npm_" + "FAKE" + "x" * 32  # fake, labelled: 36 characters after the prefix
PASSWORD = "Fake-Pass-" + "9" * 6  # fake, labelled
SNOW = "FakeSnow" + "7" * 6  # fake, labelled
VALUES = [GH, KEY_ID[4:] + AWS_SECRET, AWS_SECRET, ENTRA, NPM, PASSWORD, SNOW]


def _export(root: Path) -> Path:
    out = root / "export"
    out.mkdir()
    (out / "Case.csv").write_text(
        '"Id","Description","CreatedDate"\n'
        f'"500A","FAKE. deploy token {GH} please rotate","2026-12-01T10:00:00.000+0000"\n'
        f'"500B","FAKE. key {KEY_ID} secret {AWS_SECRET}","2026-12-02T10:00:00.000+0000"\n'
        f'"500C","FAKE. same token again: {GH}","2026-12-03T10:00:00.000+0000"\n'
        f'"500D","FAKE. password: {PASSWORD}","2026-12-04T10:00:00.000+0000"\n'
        '"500E","nothing here","2026-12-05T10:00:00.000+0000"\n',
        encoding="utf-8",
    )
    (out / "Account.json").write_text(
        json.dumps(
            {
                "records": [
                    {
                        "Id": "001A",
                        "Notes": {"Integration": f"FAKE. client secret {ENTRA}"},
                        "Tags": [f"FAKE {NPM}"],
                    },
                    {
                        "Id": "001B",
                        "Notes": f"FAKE. warehouse acme.snowflakecomputing.com password={SNOW}",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (out / "Broken.json").write_text("{not json", encoding="utf-8")
    return out


@pytest.fixture
def found(tmp_path: Path) -> tuple[dict[str, object], Path]:
    data = vl.scan(_export(tmp_path), "salesforce")
    out = tmp_path / "vendor"
    vl.write(data, out)
    return data, out


def test_every_planted_credential_is_found(found: tuple[dict[str, object], Path]) -> None:
    data, _ = found
    rows = {r["credential"]: r for r in data["found"]}  # type: ignore[attr-defined]
    gh = rows[github_hashed_token(GH)]
    assert gh["kind"] == "github_classic_pat"
    assert gh["count"] == 2
    assert gh["places"] == ["Case 500A (Description)", "Case 500C (Description)"]
    assert gh["found_at"] == "2026-12-01T10:00:00+00:00"
    assert rows[KEY_ID]["kind"] == "aws_access_key"
    assert rows[fingerprint(ENTRA)]["kind"] == "entra_client_secret"
    assert rows[fingerprint(ENTRA)]["where"] == "Account 001A (Notes.Integration)"
    assert rows[fingerprint(NPM)]["kind"] == "npm_token"
    pw = rows[fingerprint(PASSWORD)]
    assert (pw["kind"], pw["grade"], pw["display"]) == ("password", "possible", None)
    assert rows[fingerprint(SNOW)]["kind"] == "snowflake"
    assert len(rows) == 6  # the AWS secret is reported through its key ID, not alone
    assert data["records"] == 7
    assert data["gaps"] == ["Broken.json: can't read it, so it wasn't searched"]


def test_no_output_holds_a_value(found: tuple[dict[str, object], Path]) -> None:
    _, out = found
    for name in ("loot.jsonl", "loot.md"):
        text = (out / name).read_text("utf-8")
        for value in VALUES:
            assert value not in text, name
        assert "deploy token" not in text  # no record text, only IDs and field names


def test_a_value_slipping_into_a_row_stops_the_write(tmp_path: Path) -> None:
    data = vl.scan(_export(tmp_path), "salesforce")
    data["found"][0]["where"] = GH
    with pytest.raises(UnsafeFixture):
        vl.write(data, tmp_path / "out")
    assert not (tmp_path / "out" / "loot.jsonl").exists()


def test_leaks_read_loot_for_the_kinds_logs_can_show(found: tuple[dict[str, object], Path]) -> None:
    _, out = found
    report = load_leaks([out / "loot.jsonl"])
    got = {leak.credential: leak for leak in report.leaks}
    assert set(got) == {KEY_ID, github_hashed_token(GH)}
    assert got[KEY_ID].scanner == "reflex vendor loot"
    assert report.unmatchable == 4  # Entra, npm and the two passwords


def test_scope_reads_what_loot_wrote(found: tuple[dict[str, object], Path], tmp_path: Path) -> None:
    _, out = found
    grants = vg.inventory(salesforce=FIX / "salesforce-oauth.json", now=vs.read_advisory(
        FIX / "advisory.yaml").window.end)  # fmt: skip
    data, reach = vs.scope(
        vs.read_advisory(FIX / "advisory.yaml"), grants, shared=None, loot=vs.read_loot(out)
    )
    ob = tmp_path / "outbreak"
    vs.write(data, reach, ob)
    plan = op.make(op.read_exposure(ob), inventory=None, reach=op.read_reach(ob / "reach.yaml"))
    wave = {c["credential"]: w["wave"] for w in plan["waves"] for c in w["credentials"]}
    sf = "salesforce:Example Chat for Salesforce"
    assert wave[KEY_ID] > wave[sf]
    assert wave[github_hashed_token(GH)] > wave[sf]
    grades = {e["credential"]: e["grade"] for e in data["exposures"]}
    assert grades[fingerprint(PASSWORD)] == "possible"


def test_hostile_ids_and_field_names_are_inert(tmp_path: Path) -> None:
    out = tmp_path / "export"
    out.mkdir()
    hostile = "<script>x</script>‮ https://evil.example/a"
    (out / "Case.jsonl").write_text(
        json.dumps({"Id": hostile, hostile: f"FAKE key {KEY_ID}"}) + "\n", encoding="utf-8"
    )
    vl.write(vl.scan(out, "salesforce"), tmp_path / "v")
    for name in ("loot.jsonl", "loot.md"):
        text = (tmp_path / "v" / name).read_text("utf-8")
        assert "‮" not in text
        assert "https://evil" not in text
    assert "<script>" not in (tmp_path / "v" / "loot.md").read_text("utf-8")


def test_the_cli(tmp_path: Path) -> None:
    r = runner.invoke(
        app, ["vendor", "loot", "--export", str(FIX / "export"), "--out", str(tmp_path)]
    )
    assert r.exit_code == EXIT_SIGNALS, r.output
    assert "Confirmed: AWS access key AKIA…MPLE, Case 500000000000071AAA (Description)" in r.output
    empty = tmp_path / "empty"
    empty.mkdir()
    r = runner.invoke(app, ["vendor", "loot", "--export", str(empty), "--out", str(tmp_path / "e")])
    assert r.exit_code == 0, r.output
    assert "Gap: no CSV, JSON or JSONL files" in r.output
