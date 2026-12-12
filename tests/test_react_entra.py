"""v0.4 R3: ``entra.disable_service_principal`` and its undo, on httpx.MockTransport. Nothing
is sent anywhere: the transport answers every request in memory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from reflex_responder.react.entra import contain_client, sp_url
from reflex_responder.react.executors import available
from reflex_responder.react.queue import apply_due, enqueue, undo
from reflex_responder.react.state import State
from reflex_responder.safety import WriteNotAllowed
from tests.test_react_rails import (
    LATER,
    NO_ENV,
    NOW,
    SP,
    TENANT,
    _decision,
    _policy,
)

FAKE_TOKEN = "fake-graph-token"  # fake, labelled


class FakeTenant:
    """One fake tenant holding one service principal's accountEnabled."""

    def __init__(self, enabled: bool = True, fail: int | None = None) -> None:
        self.enabled = enabled
        self.fail = fail
        self.requests: list[tuple[str, str, Any]] = []
        self.client = contain_client(lambda: FAKE_TOKEN, httpx.MockTransport(self.handle))

    def graph(self, tenant: str) -> httpx.Client:
        assert tenant == TENANT
        return self.client

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {FAKE_TOKEN}"
        body: Any = json.loads(request.content) if request.content else None
        self.requests.append((request.method, str(request.url), body))
        assert str(request.url.copy_with(query=None)) == sp_url(SP)
        if request.method == "GET":
            assert request.url.params["$select"] == "id,accountEnabled"
            return httpx.Response(200, json={"id": "sp-object", "accountEnabled": self.enabled})
        assert request.method == "PATCH"
        if self.fail:
            return httpx.Response(
                self.fail, json={"error": {"code": "Authorization_RequestDenied", "message": "no"}}
            )
        self.enabled = body["accountEnabled"]
        return httpx.Response(204)


def _app(tmp_path: Path, policy: Any = None, tenant: str | None = TENANT) -> tuple[State, Any]:
    p = policy or _policy(tmp_path)
    state = State(tmp_path / "state")
    d = _decision(principal=SP, credential="key-id", source="entra:signIns", policy=p)
    enqueue([d], p, state, now=NOW, entra_tenant=tenant)
    return state, p


def _apply(state: State, p: Any, tenant: FakeTenant) -> list[tuple[Any, str]]:
    ex = available(state, graph=tenant, clock=lambda: LATER)
    return apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV)


def test_disable_and_undo_round_trip(tmp_path: Path) -> None:
    state, p = _app(tmp_path)
    tenant = FakeTenant()
    [(a, what)] = _apply(state, p, tenant)
    assert what == "applied"
    assert a.target.where == TENANT
    assert (a.before, a.after) == ({"accountEnabled": True}, {"accountEnabled": False})
    assert tenant.enabled is False
    assert [(m, b) for m, _, b in tenant.requests] == [
        ("GET", None),
        ("PATCH", {"accountEnabled": False}),
        ("GET", None),
    ]
    ex = available(state, graph=tenant, clock=lambda: LATER)
    assert undo(state, a.id, ex, execute=True, now=LATER) == "undone"
    assert tenant.enabled is True
    assert tenant.requests[-2][2] == {"accountEnabled": True}


def test_already_disabled_is_a_noop(tmp_path: Path) -> None:
    state, p = _app(tmp_path)
    tenant = FakeTenant(enabled=False)
    [(a, _)] = _apply(state, p, tenant)
    assert a.status == "noop"
    assert [m for m, _, _ in tenant.requests] == ["GET"]


def test_a_refused_patch_is_recorded_and_not_retried(tmp_path: Path) -> None:
    state, p = _app(tmp_path)
    tenant = FakeTenant(fail=403)
    [(a, what)] = _apply(state, p, tenant)
    assert a.status == "failed"
    assert "Authorization_RequestDenied" in what
    assert _apply(state, p, tenant) == []


def test_a_tenant_outside_scope_is_refused(tmp_path: Path) -> None:
    from tests.test_react_rails import REACT

    other = REACT.replace(TENANT, "00000000-0000-4000-8000-000000000002")
    state, p = _app(tmp_path, _policy(tmp_path, other, "other.yaml"))
    tenant = FakeTenant()
    [(a, what)] = _apply(state, p, tenant)
    assert a.status == "refused"
    assert "outside the policy's scope" in what
    assert tenant.requests == []


def test_the_tenant_is_never_guessed_from_the_scope(tmp_path: Path) -> None:
    state, p = _app(tmp_path, tenant=None)
    tenant = FakeTenant()
    [(a, what)] = _apply(state, p, tenant)
    assert a.status == "refused"
    assert "pass --entra-tenant" in what
    assert tenant.requests == []


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("PATCH", sp_url(SP), {"accountEnabled": False, "appRoleAssignmentRequired": True}),
        ("DELETE", sp_url(SP), None),
        (
            "POST",
            f"https://graph.microsoft.com/v1.0/applications/{SP}/removePassword",
            {"keyId": SP},
        ),
        (
            "PATCH",
            f"https://graph.microsoft.com/v1.0/applications(appId='{SP}')",
            {"accountEnabled": False},
        ),
    ],
)
def test_the_client_refuses_anything_else_before_sending(method: str, url: str, body: Any) -> None:
    from reflex_responder.safety import ReadOnlyViolation

    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(204)

    client = contain_client(None, httpx.MockTransport(handler))
    with pytest.raises((WriteNotAllowed, ReadOnlyViolation)):
        client.request(method, url, json=body)
    assert sent == []
