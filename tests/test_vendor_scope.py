"""v6.0 F2: from a vendor advisory to an outbreak list (BUILD_PLAN 26.2 goal 2). Fake exports,
fake advisory, fake credentials; nothing touches an account."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.outbreak import mode
from reflex_responder.outbreak import plan as op
from reflex_responder.react import outbreak as rob
from reflex_responder.react.state import State
from reflex_responder.shadow.policy import load
from reflex_responder.vendor import grants as vg
from reflex_responder.vendor import scope as vs

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "vendor" / "example"
TRUTH = json.loads((FIX / "scope_truth.json").read_text("utf-8"))
TENANT = "00000000-0000-4000-8000-00000000a000"
CHAT = "00000000-0000-4000-8000-0000000000d1"
NOW = datetime(2026, 12, 15, tzinfo=UTC)
runner = CliRunner()


def _grants() -> dict[str, Any]:
    return vg.inventory(
        entra=FIX / "entra",
        tenant=TENANT,
        github=FIX / "github-installations.json",
        salesforce=FIX / "salesforce-oauth.json",
        now=NOW,
    )


def _scoped(**over: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    args: dict[str, Any] = {
        "shared": vs.read_shared(FIX / "shared.yaml"),
        "loot": vs.read_loot(FIX),
    }
    args.update(over)
    adv = over.pop("adv", None) or vs.read_advisory(FIX / "advisory.yaml")
    args.pop("adv", None)
    return vs.scope(adv, _grants(), **args)


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    data, reach = _scoped()
    out = tmp_path / "outbreak"
    vs.write(data, reach, out)
    op.write(
        op.make(op.read_exposure(out), inventory=None, reach=op.read_reach(out / "reach.yaml")), out
    )
    return out


def test_every_labelled_exposure_is_found_at_its_grade() -> None:
    data, _ = _scoped()
    got = {e["credential"]: e["grade"] for e in data["exposures"]}
    assert got == TRUTH["exposed"]
    for key in TRUTH["not_exposed"]:
        assert key not in got


def test_a_publisher_only_match_is_never_confirmed() -> None:
    data, _ = _scoped()
    for e in data["exposures"]:
        if (
            "the advisory doesn't name this app" in e["via"][0]["why"]
            or "published by" in e["via"][0]["why"]
        ):
            assert e["grade"] == "possible", e["credential"]


def test_shared_credentials_are_possible_unless_the_store_was_taken() -> None:
    adv = vs.read_advisory(FIX / "advisory.yaml").model_copy(update={"secrets_taken": False})
    data, _ = _scoped(adv=adv)
    shared = {
        e["credential"]: e for e in data["exposures"] if e["stored_in"] == ["vendor:Example Chat"]
    }
    assert len(shared) == 2
    assert all(e["grade"] == "possible" for e in shared.values())


def test_missing_inputs_are_gaps() -> None:
    data, _ = _scoped(shared=None, loot=None)
    gaps = " ".join(data["gaps"])
    assert "no shared.yaml" in gaps
    assert "no loot" in gaps
    assert "grants: GitHub OAuth apps are not listed" in gaps


def test_the_plan_blocks_each_grant_before_rotating_what_it_read(folder: Path) -> None:
    plan = op.read_plan(folder)
    wave = {c["credential"]: w["wave"] for w in plan["waves"] for c in w["credentials"]}
    sf = "salesforce:Example Chat for Salesforce"
    loot = [e["credential"] for e in vs.read_loot(FIX)]
    assert all(wave[sf] < wave[x] for x in loot)
    reads = next(c for w in plan["waves"] for c in w["credentials"] if c["credential"] == sf)
    assert {r["credential"] for r in reads["reads"]} == set(loot)
    assert not any("no inventory" in g for g in plan["gaps"])
    cmd = {c["kind"]: c["command"] for w in plan["waves"] for c in w["credentials"]}
    assert "Connected Apps OAuth Usage" in cmd["salesforce_connected_app"]
    assert "outbreak mode disables its service principal" in cmd["entra_app_grant"]


def test_outbreak_mode_contains_the_confirmed_entra_grant_only(
    folder: Path, tmp_path: Path
) -> None:
    policy_path = tmp_path / "react.yaml"
    policy_path.write_text(
        'version: 1\nmode: react\nscope:\n  entra_tenants: ["' + TENANT + '"]\n'
        "caps: {per_hour: 1, per_day: 2, outbreak: 5}\nratify_window: 10m\n"
        'never:\n  principals: ["arn:aws:iam::*:role/Reflex*"]\n  credentials: []\n'
        "policies:\n  - name: keys\n    when: {detectors: [RFX-S-002], provider: aws}\n"
        "    do: aws.deactivate_access_key\n",
        encoding="utf-8",
    )
    policy = load(policy_path, today=date(2026, 12, 15))
    state = tmp_path / "state"
    st = State(state)
    d = mode.declare(
        folder, state, span=mode.parse_span("12h"), reason="advisory", now=NOW, ledger=st.ledger
    )
    added, human = rob.enqueue(d, policy, st, now=NOW, entra_tenant=TENANT)
    entra = [a for a in added if a.action == "entra.disable_service_principal"]
    assert [a.target.app_id for a in entra] == [CHAT]
    assert not any(a.credential.startswith("entra:") and CHAT not in a.credential for a in added)
    kinds = {h.kind for h in human}
    assert {"salesforce_connected_app", "openai_api_key", "github_classic_pat"} <= kinds


def test_a_disabled_entra_grant_counts_as_done(folder: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "actions.json").write_text(
        json.dumps(
            [
                {
                    "id": "RFX-X-0000000001",
                    "action": "entra.disable_service_principal",
                    "status": "applied",
                    "target": {"provider": "entra", "app_id": CHAT},
                }
            ]
        ),
        encoding="utf-8",
    )
    s = op.status(folder, heal=None, state=state)
    row = next(r for r in s["credentials"] if r["credential"] == f"entra:{CHAT}")
    assert row["state"] == "dead"
    assert "RFX-X-0000000001" in row["how"]
    assert not s["complete"]


def test_secret_values_in_an_advisory_or_shared_list_are_refused(tmp_path: Path) -> None:
    bad = tmp_path / "shared.yaml"
    bad.write_text(
        "shared:\n  - credential: AKIA000000061EXAMPLE\n    label: "
        + "ghp_"
        + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12"
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="holds a secret value"):
        vs.read_shared(bad)


def test_hostile_advisory_text_is_inert(tmp_path: Path) -> None:
    adv = vs.read_advisory(FIX / "advisory.yaml").model_copy(
        update={"name": "‮<b>x</b> https://evil.example/y", "vendor": "Example Chat"}
    )
    data, reach = _scoped(adv=adv)
    js, md, _ = vs.write(data, reach, tmp_path)
    for text in (js.read_text("utf-8"), md.read_text("utf-8")):
        assert "‮" not in text
        assert "https://evil" not in text
    assert "<b>" not in md.read_text("utf-8")


def test_the_cli_runs_from_grants_to_status(tmp_path: Path) -> None:
    v, o = tmp_path / "vendor", tmp_path / "outbreak"
    r = runner.invoke(
        app,
        [
            "vendor", "grants", "--out", str(v), "--entra", str(FIX / "entra"),
            "--entra-tenant", TENANT, "--github", str(FIX / "github-installations.json"),
            "--salesforce", str(FIX / "salesforce-oauth.json"),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    r = runner.invoke(
        app,
        [
            "vendor", "scope", "--advisory", str(FIX / "advisory.yaml"), "--grants", str(v),
            "--shared", str(FIX / "shared.yaml"), "--loot", str(FIX), "--out", str(o),
        ],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    assert "4 grant(s) and 4 other credential(s) exposed: 6 Confirmed, 2 Possible." in r.output
    r = runner.invoke(app, ["outbreak", "plan", "--dir", str(o), "--reach", str(o / "reach.yaml")])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["outbreak", "status", "--dir", str(o)])
    assert r.exit_code == 9
