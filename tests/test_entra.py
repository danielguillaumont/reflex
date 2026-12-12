"""M6: Entra provider against the synthetic Entra Burst."""

from pathlib import Path

import pytest

from reflex_responder.catalogs import entra as entra_catalog
from reflex_responder.explain import Fixture, build_provider, run_explain
from reflex_responder.gate import score
from reflex_responder.ledger import Ledger
from reflex_responder.models import Case, Grade, Phase
from reflex_responder.providers.entra import (
    APP_SELECT,
    BETA,
    GRAPH,
    activity_by,
    audit_kind,
    kv_query,
)
from reflex_responder.report import write_case
from reflex_responder.sources.base import ResponseStore
from reflex_responder.sources.http import recorded
from tests import entra_burst as eb


def _run(tmp_path: Path, store: ResponseStore | None = None, **meta: object) -> Case:
    folder = eb.write(tmp_path / "fixture")
    fx = Fixture.load(folder)
    fx.meta.update(meta)
    ledger = Ledger(tmp_path / "ledger.jsonl")
    provider = build_provider(
        fx.ref(),
        fx.settings(),
        case_id=fx.meta["case_id"],
        ledger=ledger,
        replay=store or fx.store,
    )
    return run_explain(fx.ref(), provider, fx.ctx(), mode="replay", synthetic=True)


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> Case:
    return _run(tmp_path_factory.mktemp("entra"))


def test_identify_by_hint_without_the_secret(case: Case) -> None:
    ident = case.identity
    assert ident is not None
    assert (ident.principal_name, ident.principal_id, ident.credential_id) == (
        "legacy-sync-app",
        eb.SP_ID,
        eb.KEY_ID,
    )
    assert ident.status == "active"
    assert ident.owners == ["platform-team@contoso.example"]
    assert ident.credential_expires_at is not None


def test_reach(case: Case) -> None:
    by = {g.permission: g for g in case.grants}
    assert by["Application.ReadWrite.OwnedBy"].tier0
    assert by["Application.ReadWrite.OwnedBy"].grade is Grade.CONFIRMED
    assert not by["User.Read.All"].tier0
    assert by["Key Vault Secrets User"].tier0
    assert not by["Reader"].tier0
    owner = by["owner of application"]
    assert owner.grade is Grade.POSSIBLE


def test_signins_are_narrowed_to_the_leaked_secret(case: Case) -> None:
    signins = [e for e in case.events if e.source == "entra:signIns"]
    assert len(signins) == 7  # 5 before, 2 after; the other secret's sign-in is excluded
    assert all(e.credential_id == eb.KEY_ID for e in signins)
    after = [e for e in signins if e.phase is Phase.AFTER_LEAK]
    assert all(e.novel_network for e in after)


def test_activity_log_drops_started_duplicates(case: Case) -> None:
    ops = [e.action for e in case.events if e.source == "azure:ActivityLog"]
    assert ops.count("azure:Microsoft.Authorization/roleAssignments/write") == 1


def test_children_and_findings(case: Case) -> None:
    assert [(c.kind, c.id) for c in case.children] == [("app_credential", "legacy-sync-app")]
    ids = {f.id for f in case.findings}
    assert {"RFX-E-001", "RFX-E-002", "RFX-E-003", "RFX-E-004"} <= ids
    # 30-day sign-in and audit retention inside a 90-day window is a gap, not silence.
    assert "RFX-C-001" in ids


def test_release_gate(case: Case) -> None:
    result = score(case, eb.ground_truth())
    assert result.missing_actions == []
    assert result.passed


def test_next_moves(case: Case) -> None:
    joined = "\n".join(case.next_moves)
    assert f"az ad sp update --id {eb.APP_ID} --set accountEnabled=false" in joined
    assert f"--key-id {eb.KEY_ID}" in joined


def test_secret_never_reaches_any_output(case: Case, tmp_path: Path) -> None:
    folder = write_case(case, tmp_path, ledger=Ledger(tmp_path / "l.jsonl"))
    for f in folder.iterdir():
        assert eb.SECRET not in f.read_text(encoding="utf-8"), f.name
    fixture = eb.write(tmp_path / "fx")
    for f in fixture.iterdir():
        assert eb.SECRET not in f.read_text(encoding="utf-8"), f.name


def test_ambiguous_hint_never_guesses(tmp_path: Path) -> None:
    calls = eb.calls()
    first = calls[0]
    first.response["body"]["value"][0]["passwordCredentials"].append(
        eb._secret(eb._guid(0xF1), str(eb.REF.hint))
    )
    case = _run(tmp_path, ResponseStore(calls))
    assert case.identity is None
    assert any("--app-id" in n for n in case.notes)


def test_app_id_path(tmp_path: Path) -> None:
    app = eb._app(
        eb.APP_ID, eb.APP_OBJECT, "legacy-sync-app", [eb._secret(eb.KEY_ID, str(eb.REF.hint))]
    )
    calls = [
        recorded(
            "entra",
            eb.TENANT,
            "GET",
            f"{GRAPH}/applications(appId='{eb.APP_ID}')",
            app,
            params={"$select": APP_SELECT},
        ),
        *eb.calls()[2:],
    ]
    folder = eb.write(tmp_path / "fixture")
    fx = Fixture.load(folder)
    fx.meta["credential"]["app_id"] = eb.APP_ID
    provider = build_provider(
        fx.ref(), fx.settings(), case_id="RFX-1", ledger=None, replay=ResponseStore(calls)
    )
    case = run_explain(fx.ref(), provider, fx.ctx(), mode="replay")
    assert case.identity is not None
    assert case.identity.credential_id == eb.KEY_ID


def test_missing_signin_license_is_a_gap(tmp_path: Path) -> None:
    calls = [c for c in eb.calls() if "signIns" not in c.params["url"]]
    calls.append(
        recorded(
            "entra",
            eb.TENANT,
            "GET",
            f"{BETA}/auditLogs/signIns",
            None,
            params=next(c for c in eb.calls() if "signIns" in c.params["url"]).params["params"],
            status=403,
            error={
                "Code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                "Message": "needs P1",
            },
        )
    )
    case = _run(tmp_path, ResponseStore(calls))
    cov = next(c for c in case.coverage if c.source == "entra:signIns")
    assert not cov.available
    assert "P1 or P2" in (cov.reason or "")


def test_other_callers_activity_is_dropped(case: Case) -> None:
    every = [e.target or "" for e in case.suspect_events + case.responder_events]
    assert not any(t.endswith("roleAssignments/y") for t in every)
    assert not any(c.id.endswith("roleAssignments/y") for c in case.children)


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("Update application - Certificates and secrets management", "app_credential"),
        ("Update application \u2013 Certificates and secrets management ", "app_credential"),
        ("ADD SERVICE PRINCIPAL CREDENTIALS", "sp_credential"),
        ("Add eligible member to role in PIM completed (permanent)", "role_member"),
        ("Add member to role in PIM requested (timebound)", "role_member"),
        ("Add member to role outside of PIM (permanent)", "role_member"),
        ("Add member to group", "group_member"),
        ("Add member to roles and more", None),
        ("Update user", None),
    ],
)
def test_audit_names_match_docs_and_real_logs(name: str, kind: str | None) -> None:
    assert audit_kind(name, entra_catalog().children_audit) == kind


def test_activity_caller_is_matched_by_app_id_object_id_or_claim() -> None:
    app, sp = "AAAA-app", "bbbb-sp"
    assert activity_by({"caller": "aaaa-app"}, app, sp)
    assert activity_by({"caller": "BBBB-SP"}, app, sp)
    assert activity_by({"caller": "x", "claims": {"appid": app}}, app, sp)
    assert not activity_by({"caller": "someone@example.com"}, app, sp)
    assert not activity_by({}, app, None)


def test_key_vault_query_skips_rbac_vaults() -> None:
    assert "enableRbacAuthorization" in kv_query("sp")


def test_retention_note_covers_free_and_premium(case: Case) -> None:
    assert any("7 days on Free" in n for n in case.notes)
