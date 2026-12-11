from reflex_responder.findings import evaluate
from reflex_responder.models import Phase, Result
from tests.builders import sample_case


def _ids(case: object) -> list[str]:
    from reflex_responder.models import Case

    assert isinstance(case, Case)
    return [f.id for f in evaluate(case)]


def test_sample_case_raises_expected_findings() -> None:
    ids = _ids(sample_case())
    assert ids[:2] == ["RFX-E-002", "RFX-E-003"]  # critical first
    for expected in ["RFX-E-001", "RFX-E-004", "RFX-E-005", "RFX-E-006", "RFX-C-001"]:
        assert expected in ids


def test_no_leak_time_means_no_novel_network_finding() -> None:
    case = sample_case()
    for e in case.events:
        e.phase = Phase.UNSPLIT
    assert "RFX-E-002" not in _ids(case)


def test_burst_needs_denied_calls() -> None:
    case = sample_case()
    for e in case.events:
        e.result = Result.SUCCESS
    assert "RFX-E-005" not in _ids(case)


def test_responder_events_never_count() -> None:
    case = sample_case()
    for e in case.events:
        e.responder = True
    ids = _ids(case)
    assert "RFX-E-002" not in ids
    assert "RFX-E-005" not in ids


def test_inactive_short_lived_credential() -> None:
    case = sample_case()
    assert case.identity is not None
    case.identity.status = "inactive"
    case.identity.credential_expires_at = case.created_at
    ids = _ids(case)
    assert "RFX-E-001" not in ids
    assert "RFX-E-006" not in ids
