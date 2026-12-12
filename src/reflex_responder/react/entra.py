"""``entra.disable_service_principal`` (BUILD_PLAN 19.5): set the app's service principal to
``accountEnabled: false`` in the tenant; undo sets it back.

Every request goes through ``contain_client``: GETs must pass the read-only check, and the
one write must pass ``safety.check_http_contain``. Tests run on httpx.MockTransport only."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

import httpx

from reflex_responder.react.aws import ContainError, Log
from reflex_responder.react.state import PendingAction
from reflex_responder.safety import check_http_contain
from reflex_responder.sources.http import check_http

GRAPH = "https://graph.microsoft.com/v1.0"


def sp_url(app_id: str) -> str:
    """The service principal, addressed by its app's ID (Graph's alternate key)."""
    return f"{GRAPH}/servicePrincipals(appId='{app_id}')"


def _guard(request: httpx.Request) -> None:
    url = str(request.url.copy_with(query=None))
    if request.method == "PATCH":
        check_http_contain("PATCH", url, json.loads(request.content or b"null"))
    else:
        check_http(request.method, url)


def contain_client(
    token: Callable[[], str] | None, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    """An httpx client that refuses any request off the allowlists before it is sent."""

    def auth(request: httpx.Request) -> None:
        if token is not None:
            request.headers["Authorization"] = f"Bearer {token()}"

    return httpx.Client(
        timeout=30.0,
        transport=transport,
        headers={"User-Agent": "reflex-contain"},
        event_hooks={"request": [_guard, auth]},
    )


class GraphClients(Protocol):
    def graph(self, tenant: str) -> httpx.Client:
        """A ``contain_client`` signed in to ``tenant``."""


class LiveGraph:
    """Signs in with DefaultAzureCredential: run it as the containment app, never as the
    read-only one (docs/permissions.md). Never used in tests or CI."""

    def __init__(self) -> None:
        self._clients: dict[str, httpx.Client] = {}

    def graph(self, tenant: str) -> httpx.Client:  # pragma: no cover - live only
        if tenant not in self._clients:
            from azure.identity import DefaultAzureCredential

            cred = DefaultAzureCredential(additionally_allowed_tenants=[tenant])

            def token() -> str:
                scope = "https://graph.microsoft.com/.default"
                return str(cred.get_token(scope, tenant_id=tenant).token)

            self._clients[tenant] = contain_client(token)
        return self._clients[tenant]


class DisableServicePrincipal:
    def __init__(self, clients: GraphClients, log: Log, clock: Callable[[], datetime]) -> None:
        self.clients = clients
        self.log = log
        self.clock = clock

    def _call(self, action: PendingAction, method: str, body: Any = None) -> Any:
        tenant = str(action.target.where)
        app_id = str(action.target.app_id)
        url = sp_url(app_id)
        params: dict[str, Any] = {"tenant": tenant, "appId": app_id}
        if method == "GET":
            # TODO(verify): $select on the appId alternate key, in a lab tenant.
            resp = self.clients.graph(tenant).get(url, params={"$select": "id,accountEnabled"})
        else:
            params["body"] = body
            resp = self.clients.graph(tenant).request(method, url, json=body)
        expected = 200 if method == "GET" else 204
        if resp.status_code != expected:
            code = f"HTTP{resp.status_code}"
            message = ""
            try:
                err = resp.json().get("error", {})
                code, message = str(err.get("code", code)), str(err.get("message", ""))
            except (ValueError, AttributeError):
                pass
            self.log(f"{method} servicePrincipals", params, f"error {code}")
            raise ContainError(f"Graph {method} servicePrincipal failed: {code}: {message}")
        self.log(f"{method} servicePrincipals", params, "ok")
        return resp.json() if method == "GET" else None

    def read(self, action: PendingAction) -> dict[str, Any]:
        body = self._call(action, "GET")
        enabled = body.get("accountEnabled") if isinstance(body, dict) else None
        if not isinstance(enabled, bool):
            raise ContainError("Graph returned no accountEnabled for the service principal")
        return {"accountEnabled": enabled}

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        return state.get("accountEnabled") is False

    def apply(self, action: PendingAction) -> None:
        self._call(action, "PATCH", {"accountEnabled": False})

    def undo(self, action: PendingAction) -> None:
        if action.before is None:
            raise ContainError(f"{action.id} has no recorded before-state to restore")
        self._call(action, "PATCH", {"accountEnabled": action.before["accountEnabled"]})


def executors(
    clients: GraphClients, log: Log, clock: Callable[[], datetime]
) -> dict[str, DisableServicePrincipal]:
    return {"entra.disable_service_principal": DisableServicePrincipal(clients, log, clock)}
