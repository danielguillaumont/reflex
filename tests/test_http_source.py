import httpx
import pytest
import respx

from reflex_responder.ledger import Ledger, verify
from reflex_responder.safety import ReadOnlyViolation
from reflex_responder.sources.base import CallError, ReplayMiss, ResponseStore
from reflex_responder.sources.http import HttpSource, check_http, recorded

GRAPH = "https://graph.microsoft.com/v1.0"


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("POST", f"{GRAPH}/applications/x/addPassword", None),
        ("PATCH", f"{GRAPH}/servicePrincipals/x", None),
        ("DELETE", "https://api.github.com/authorizations/1", None),
        ("PUT", "https://management.azure.com/subscriptions/x", None),
        ("GET", "https://evil.example.com/steal", None),
        ("GET", "http://graph.microsoft.com/v1.0/users", None),
        ("POST", f"{GRAPH}/$batch", {"requests": [{"method": "PATCH", "url": "/users/x"}]}),
        ("POST", "https://api.github.com/graphql", {"query": "mutation {}"}),
    ],
)
def test_writes_and_unknown_hosts_are_blocked(method: str, url: str, body: object) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_http(method, url, body)


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("GET", f"{GRAPH}/applications", None),
        ("GET", "https://api.github.com/orgs/lab/audit-log", None),
        ("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources", {}),
        ("POST", f"{GRAPH}/$batch", {"requests": [{"method": "GET", "url": "/users"}]}),
        (
            "POST",
            "https://api.loganalytics.azure.com/v1/workspaces/00000000-0000-0000-0000-000000000000/query",
            {},
        ),
    ],
)
def test_reads_are_allowed(method: str, url: str, body: object) -> None:
    check_http(method, url, body)


@pytest.mark.mock_http
@respx.mock
def test_live_guard_blocks_before_send_and_never_records_auth() -> None:
    route = respx.get(f"{GRAPH}/users").mock(
        return_value=httpx.Response(200, json={"value": []}, headers={"Set-Cookie": "x"})
    )
    store = ResponseStore()
    src = HttpSource("entra", "RFX-20261211-0a0a", record=store, token=lambda host: "tok-secret")
    resp = src.get(f"{GRAPH}/users")
    assert resp.body == {"value": []}
    assert route.calls.last.request.headers["user-agent"].startswith("reflex/")
    assert "tok-secret" not in repr(store.calls)
    assert store.calls[0].response["headers"] == {}
    with pytest.raises(ReadOnlyViolation):
        src.request("DELETE", f"{GRAPH}/users/x")


@pytest.mark.mock_http
@respx.mock
def test_live_errors_become_call_errors() -> None:
    respx.get(f"{GRAPH}/applications").mock(
        return_value=httpx.Response(403, json={"error": {"code": "Forbidden", "message": "no"}})
    )
    src = HttpSource("entra", "RFX-20261211-0a0a", token=lambda host: "t")
    with pytest.raises(CallError) as err:
        src.get(f"{GRAPH}/applications")
    assert err.value.code == "Forbidden"


def test_replay_round_trip_and_ledger(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    store = ResponseStore(
        [
            recorded(
                "github",
                "lab",
                "GET",
                "https://api.github.com/user",
                {"login": "octo"},
                headers={"x-oauth-scopes": "repo"},
            ),
            recorded(
                "github",
                "lab",
                "GET",
                "https://api.github.com/orgs/lab",
                None,
                status=404,
                error={"Code": "HTTP404", "Message": "Not Found"},
            ),
        ]
    )
    ledger = Ledger(tmp_path / "ledger.jsonl")
    src = HttpSource("github", "RFX-20261211-0a0a", ledger=ledger, replay=store, account="lab")
    resp = src.get("https://api.github.com/user")
    assert (resp.body, resp.headers["x-oauth-scopes"]) == ({"login": "octo"}, "repo")
    with pytest.raises(CallError):
        src.get("https://api.github.com/orgs/lab")
    with pytest.raises(ReplayMiss):
        src.get("https://api.github.com/orgs/other")
    assert verify(ledger.path).count == 2
