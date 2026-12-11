"""M7: GitHub provider against the synthetic GitHub Burst."""

from pathlib import Path

import pytest

from reflex_responder.explain import Fixture, Settings, build_provider, run_explain
from reflex_responder.gate import score
from reflex_responder.ledger import Ledger
from reflex_responder.models import Case, Grade, Phase
from reflex_responder.providers.github import API, parse_expiry
from reflex_responder.report import write_case
from reflex_responder.sources.base import ResponseStore
from reflex_responder.sources.http import recorded
from tests import github_burst as gb


def _run(tmp_path: Path, store: ResponseStore | None = None, probe: bool = True) -> Case:
    folder = gb.write(tmp_path / "fixture")
    fx = Fixture.load(folder)
    settings = fx.settings()
    settings.probe = probe
    provider = build_provider(
        fx.ref(),
        settings,
        case_id=gb.CASE_ID,
        ledger=Ledger(tmp_path / "l.jsonl"),
        replay=store or fx.store,
    )
    return run_explain(fx.ref(), provider, fx.ctx(), mode="replay", synthetic=True)


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> Case:
    return _run(tmp_path_factory.mktemp("gh"))


def test_identify(case: Case) -> None:
    ident = case.identity
    assert ident is not None
    assert (ident.principal_name, ident.status, ident.credential_id) == (
        gb.LOGIN,
        "active",
        gb.TOKEN_ID,
    )
    assert ident.credential_expires_at == parse_expiry("2027-03-01 00:00:00 UTC")


def test_reach_from_scopes_and_org_role(case: Case) -> None:
    by = {g.permission: g for g in case.grants}
    assert by["workflow"].tier0
    assert by["workflow"].grade is Grade.CONFIRMED
    assert by["repo"].tier0
    assert not by["read:org"].tier0
    assert not by["org role: member"].tier0


def test_responder_is_separated(case: Case) -> None:
    assert len(case.responder_events) == 1
    assert all("reflex/" not in (e.user_agent or "") for e in case.suspect_events)


def test_trace_and_gate(case: Case) -> None:
    after = [e for e in case.suspect_events if e.phase is Phase.AFTER_LEAK]
    assert len(after) == 4
    assert all(e.novel_network for e in after)
    result = score(case, gb.ground_truth())
    assert result.missing_actions == []
    assert result.missing_children == []
    assert result.contamination == 0
    assert result.passed


def test_git_events_are_a_stated_gap(case: Case) -> None:
    git = next(c for c in case.coverage if c.source.startswith("github:git events"))
    assert not git.available
    assert "Git events" in (git.reason or "")


def test_next_moves_never_contain_the_token(case: Case) -> None:
    joined = "\n".join(case.next_moves)
    assert gb.TOKEN not in joined
    assert "personal-access-tokens -f action=revoke" in joined
    assert "webhook 77" in joined


def test_token_never_reaches_any_output(case: Case, tmp_path: Path) -> None:
    folder = write_case(case, tmp_path, ledger=Ledger(tmp_path / "l2.jsonl"))
    for f in [*folder.iterdir(), *gb.write(tmp_path / "fx").iterdir()]:
        assert gb.TOKEN not in f.read_text(encoding="utf-8"), f.name


def test_no_enterprise_and_no_probe_means_unknown(tmp_path: Path) -> None:
    first = gb.calls()[0]
    denied = recorded(
        "github",
        gb.ORG,
        "GET",
        first.params["url"],
        None,
        params=first.params["params"],
        status=404,
        error={"Code": "HTTP404", "Message": "Not Found"},
    )
    case = _run(tmp_path, ResponseStore([denied]), probe=False)
    assert case.identity is None
    assert any("Enterprise Cloud" in n for n in case.notes)
    assert any("--probe" in n for n in case.notes)


def test_no_enterprise_with_probe_still_identifies(tmp_path: Path) -> None:
    calls = gb.calls()
    denied = recorded(
        "github",
        gb.ORG,
        "GET",
        calls[0].params["url"],
        None,
        params=calls[0].params["params"],
        status=404,
        error={"Code": "HTTP404", "Message": "Not Found"},
    )
    case = _run(tmp_path, ResponseStore([denied, *calls[2:]]))
    assert case.identity is not None
    assert case.identity.principal_name == gb.LOGIN
    cov = next(c for c in case.coverage if c.source == "github:audit-log")
    assert not cov.available
    assert case.events == []


def test_revoked_token_probe(tmp_path: Path) -> None:
    calls = gb.calls()
    probe_401 = recorded(
        "github-probe",
        gb.ORG,
        "GET",
        f"{API}/user",
        None,
        status=401,
        error={"Code": "HTTP401", "Message": "Bad credentials"},
    )
    case = _run(tmp_path, ResponseStore([*calls[:2], probe_401, *calls[3:]]))
    assert case.identity is not None
    assert case.identity.status == "inactive"


def test_live_requires_org() -> None:
    from reflex_responder.intake import CredentialKind, build_ref

    ref = build_ref(CredentialKind.GITHUB_CLASSIC_PAT, gb.TOKEN)
    with pytest.raises(ValueError, match="--github-org"):
        build_provider(ref, Settings(), case_id="RFX-1", ledger=None)
