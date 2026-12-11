"""HTTP source for Microsoft Graph, Azure Resource Manager, Log Analytics and GitHub.

Read-only by construction (ADR-0001): ``check_http`` allows GET to known hosts, and POST only
to query endpoints that can't change anything. The same check runs in an httpx request hook,
the last step before a request is sent. Authorization headers are never recorded or ledgered.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from reflex_responder import __version__
from reflex_responder.ledger import Ledger
from reflex_responder.safety import ReadOnlyViolation
from reflex_responder.sources.base import CallError, Recorded, ResponseStore, call_key

GET_HOSTS = frozenset(
    {
        "graph.microsoft.com",
        "management.azure.com",
        "api.loganalytics.io",
        "api.loganalytics.azure.com",
        "api.github.com",
    }
)
# POST endpoints that only read: Resource Graph queries, Log Analytics KQL, Graph $batch
# (whose inner requests are checked separately).
_POST_ALLOWED = (
    re.compile(r"^https://management\.azure\.com/providers/Microsoft\.ResourceGraph/resources$"),
    re.compile(r"^https://api\.loganalytics\.(io|azure\.com)/v1/workspaces/[0-9a-fA-F-]+/query$"),
    re.compile(r"^https://graph\.microsoft\.com/(v1\.0|beta)/\$batch$"),
)
# Response headers worth keeping (scopes, expiry, paging). Everything else is dropped.
KEEP_HEADERS = frozenset(
    {
        "x-oauth-scopes",
        "x-accepted-oauth-scopes",
        "github-authentication-token-expiration",
        "link",
        "x-github-sso",
    }
)


def check_http(method: str, url: str, body: Any = None) -> None:
    method = method.upper()
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ReadOnlyViolation(f"Only HTTPS is allowed ({url}); nothing was sent.")
    base = f"https://{parts.netloc}{parts.path}"
    if method == "GET":
        if parts.hostname not in GET_HOSTS:
            raise ReadOnlyViolation(f"GET to {parts.hostname} is not allowed; nothing was sent.")
        return
    if method == "POST" and any(p.match(base) for p in _POST_ALLOWED):
        if base.endswith("/$batch"):
            for req in (body or {}).get("requests", []):
                if str(req.get("method", "GET")).upper() != "GET":
                    raise ReadOnlyViolation("Graph $batch may only contain GET requests.")
        return
    raise ReadOnlyViolation(f"{method} {base} is not on the read-only allowlist; nothing was sent.")


def responder_user_agent(case_id: str) -> str:
    return f"reflex/{__version__} case/{case_id}"


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: Any

    def json(self) -> Any:
        return self.body


@dataclass
class HttpSource:
    """One provider's HTTP context (entra or github), live or replayed."""

    provider: str
    case_id: str
    ledger: Ledger | None = None
    replay: ResponseStore | None = None
    record: ResponseStore | None = None
    token: Callable[[str], str] | None = None  # audience/host -> bearer token, live only
    account: str | None = None  # tenant ID or GitHub org, for fixture keys
    _client: httpx.Client | None = field(default=None, repr=False)

    @property
    def mode(self) -> str:
        return "replay" if self.replay is not None else "live"

    def get(self, url: str, params: dict[str, Any] | None = None) -> HttpResponse:
        return self.request("GET", url, params=params)

    def post(self, url: str, body: Any) -> HttpResponse:
        return self.request("POST", url, body=body)

    def request(
        self, method: str, url: str, *, params: dict[str, Any] | None = None, body: Any = None
    ) -> HttpResponse:
        check_http(method, url, body)
        call_params = {"url": url, "params": params or {}, "body": body}
        host = urlsplit(url).hostname or ""
        if self.replay is not None:
            key = call_key(self.provider, self.account, None, host, method, call_params)
            rec = self.replay.find(key)
            self._log(method, host, call_params, rec.response, rec.error)
            if rec.error:
                raise CallError(rec.error.get("Code", "Error"), rec.error.get("Message", ""))
            r = rec.response or {}
            return HttpResponse(
                int(r.get("status", 200)), dict(r.get("headers", {})), r.get("body")
            )
        return self._live(method, url, host, params, body, call_params)

    def _http(self) -> httpx.Client:
        if self._client is None:

            def guard(request: httpx.Request) -> None:
                body = None
                if request.method == "POST" and request.content:
                    body = json.loads(request.content)
                check_http(request.method, str(request.url.copy_with(query=None)), body)

            self._client = httpx.Client(
                timeout=30.0,
                headers={"User-Agent": responder_user_agent(self.case_id)},
                event_hooks={"request": [guard]},
            )
        return self._client

    def _live(
        self,
        method: str,
        url: str,
        host: str,
        params: dict[str, Any] | None,
        body: Any,
        call_params: dict[str, Any],
    ) -> HttpResponse:
        if self.token is None:
            raise RuntimeError(f"No credential configured for {self.provider}.")
        headers = {"Authorization": f"Bearer {self.token(host)}"}
        if host == "api.github.com":
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        resp = self._http().request(method, url, params=params, json=body, headers=headers)
        kept = {k.lower(): v for k, v in resp.headers.items() if k.lower() in KEEP_HEADERS}
        try:
            payload: Any = resp.json()
        except ValueError:
            payload = None
        error = None
        if resp.status_code >= 400:
            code = f"HTTP{resp.status_code}"
            message = ""
            if isinstance(payload, dict):
                err = payload.get("error")
                if isinstance(err, dict):
                    code = str(err.get("code", code))
                    message = str(err.get("message", ""))
                elif "message" in payload:
                    message = str(payload["message"])
            error = {"Code": code, "Message": message}
        response = {"status": resp.status_code, "headers": kept, "body": payload}
        if self.record is not None:
            self.record.add(
                Recorded(
                    self.provider, self.account, None, host, method, call_params, response, error
                )
            )
        self._log(method, host, call_params, response, error)
        if error:
            raise CallError(error["Code"], error["Message"])
        return HttpResponse(resp.status_code, kept, payload)

    def _log(self, method: str, host: str, params: Any, response: Any, error: Any) -> None:
        if self.ledger is not None:
            self.ledger.append(
                method,
                service=f"{self.provider}:{host}",
                params=params,
                response=error or response,
                status="error" if error else "ok",
                mode=self.mode,
            )


def recorded(
    provider: str,
    account: str | None,
    method: str,
    url: str,
    body: Any,
    *,
    params: dict[str, Any] | None = None,
    request_body: Any = None,
    status: int = 200,
    headers: dict[str, str] | None = None,
    error: dict[str, str] | None = None,
) -> Recorded:
    """Build a fixture entry for an HTTP call (used by tests and synthetic fixtures)."""
    host = urlsplit(url).hostname or ""
    call_params = {"url": url, "params": params or {}, "body": request_body}
    response = {"status": status, "headers": headers or {}, "body": body}
    return Recorded(provider, account, None, host, method, call_params, response, error)
