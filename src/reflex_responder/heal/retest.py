"""The prove-dead retests: ask the provider whether the old secret still works (BUILD_PLAN 20.5).

These are the only calls Reflex makes with an old secret. They run only with ``--probe``, carry
Reflex's user agent, and return an outcome and the provider's error code. They never return a
response body: a token that a working Entra secret gets back is dropped unread."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from reflex_responder.heal.prove import Retest
from reflex_responder.intake import Secret
from reflex_responder.safety import check_probe_http, install_aws_guard
from reflex_responder.sources.http import check_http, responder_user_agent

# Authentication refusals. The STS common errors page lists UnrecognizedClientException for a
# key "not in our records". TODO(verify): the exact codes STS returns for an inactive and for a
# deleted key, and for a wrong secret (SignatureDoesNotMatch), in a lab account.
AWS_REFUSED = frozenset(
    {"InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch"}
)
# AADSTS7000215 invalid secret, 7000222 expired secret, 7000112 application disabled.
# TODO(verify): the wording on the live error-code page, and 700016 (app not found in tenant).
ENTRA_REFUSED = frozenset({"AADSTS7000215", "AADSTS7000222", "AADSTS7000112", "AADSTS700016"})
GITHUB_USER = "https://api.github.com/user"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"


@dataclass(frozen=True)
class RetestResult:
    outcome: Retest
    source: str
    code: str | None = None
    note: str = ""


# -- AWS --------------------------------------------------------------------------------------

StsFactory = Callable[[str, Secret, str], Any]


def _live_sts(key_id: str, secret: Secret, user_agent: str) -> Any:  # pragma: no cover - live
    import boto3
    from botocore.config import Config

    return boto3.client(
        "sts",
        region_name="us-east-1",
        aws_access_key_id=key_id,
        aws_secret_access_key=secret.reveal(),
        config=Config(user_agent_extra=user_agent, retries={"max_attempts": 1}),
    )


def aws(key_id: str, secret: Secret, case_id: str, sts: StsFactory = _live_sts) -> RetestResult:
    """STS GetCallerIdentity signed with the old key. It needs no permission at all."""
    from botocore.exceptions import BotoCoreError, ClientError

    source = "sts:GetCallerIdentity"
    client = install_aws_guard(sts(key_id, secret, responder_user_agent(case_id)))
    try:
        out = client.get_caller_identity()
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", "Error"))
        outcome = Retest.REFUSED if code in AWS_REFUSED else Retest.UNKNOWN
        return RetestResult(outcome, source, code)
    except BotoCoreError as exc:
        return RetestResult(Retest.UNKNOWN, source, type(exc).__name__)
    return RetestResult(Retest.ACCEPTED, source, note=f"accepted as {out.get('Arn')}")


# -- Entra ------------------------------------------------------------------------------------


def _probe_guard(request: httpx.Request) -> None:
    check_probe_http(request.method, str(request.url.copy_with(query=None)))


def entra(
    tenant: str,
    app_id: str,
    secret: Secret,
    case_id: str,
    transport: httpx.BaseTransport | None = None,
) -> RetestResult:
    """A client-credentials token request with the old secret."""
    source = "entra:oauth2/v2.0/token"
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    form = {
        "client_id": app_id,
        "client_secret": secret.reveal(),
        "scope": GRAPH_SCOPE,
        "grant_type": "client_credentials",
    }
    with httpx.Client(
        timeout=30.0,
        transport=transport,
        headers={"User-Agent": responder_user_agent(case_id)},
        event_hooks={"request": [_probe_guard]},
    ) as client:
        try:
            resp = client.post(url, data=form)
        except httpx.HTTPError as exc:
            return RetestResult(Retest.UNKNOWN, source, type(exc).__name__)
        if resp.status_code == 200:
            # A working secret: the body holds a live access token. It is never read.
            resp.close()
            return RetestResult(Retest.ACCEPTED, source, note="a token was issued and dropped")
        error, codes = _entra_error(resp)
    refused = bool(codes & ENTRA_REFUSED) or error == "invalid_client"
    code = ",".join(sorted(codes)) or error or f"HTTP{resp.status_code}"
    return RetestResult(Retest.REFUSED if refused else Retest.UNKNOWN, source, code)


def _entra_error(resp: httpx.Response) -> tuple[str | None, set[str]]:
    """The OAuth ``error`` and the AADSTS codes of an error response.
    TODO(verify): ``error_codes`` is the numeric list in Entra's token error responses."""
    try:
        body = resp.json()
    except ValueError:
        return None, set()
    if not isinstance(body, dict):
        return None, set()
    codes = {f"AADSTS{c}" for c in body.get("error_codes") or [] if isinstance(c, int)}
    error = body.get("error")
    return (str(error) if error else None), codes


# -- GitHub -----------------------------------------------------------------------------------


def _read_guard(request: httpx.Request) -> None:
    check_http(request.method, str(request.url.copy_with(query=None)))


def github(
    token: Secret, case_id: str, transport: httpx.BaseTransport | None = None
) -> RetestResult:
    """GET /user with the old token. 401 is refused; 200 means it works, whatever its scopes."""
    source = "github:GET /user"
    headers = {
        "User-Agent": responder_user_agent(case_id),
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Authorization": f"Bearer {token.reveal()}",
    }
    with httpx.Client(
        timeout=30.0, transport=transport, event_hooks={"request": [_read_guard]}
    ) as client:
        try:
            resp = client.get(GITHUB_USER, headers=headers)
        except httpx.HTTPError as exc:
            return RetestResult(Retest.UNKNOWN, source, type(exc).__name__)
    if resp.status_code == 200:
        login = (
            resp.json().get("login")
            if resp.headers.get("content-type", "").startswith("application/json")
            else None
        )
        return RetestResult(Retest.ACCEPTED, source, note=f"accepted as {login or 'a user'}")
    if resp.status_code == 401:
        return RetestResult(Retest.REFUSED, source, "HTTP401")
    return RetestResult(Retest.UNKNOWN, source, f"HTTP{resp.status_code}")
