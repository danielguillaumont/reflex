"""v0.5 L1: prove dead. Retests run on botocore Stubber and httpx.MockTransport; inventory runs
on in-memory fakes. Nothing is sent anywhere, and every credential here is fake."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import httpx
import pytest
from botocore.stub import Stubber
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ALIVE, EXIT_SIGNALS, app
from reflex_responder.heal import inventory as inv
from reflex_responder.heal import retest as rt
from reflex_responder.heal.prove import Inventory, LogUse, Retest, Verdict, grade, log_use
from reflex_responder.heal.verify import prove_dead
from reflex_responder.intake import Secret, read_credential
from reflex_responder.ledger import Ledger, verify
from reflex_responder.models import Event, Result
from reflex_responder.safety import ReadOnlyViolation, check_probe_http
from reflex_responder.sources.base import CallError
from tests import entra_burst, fakes, github_burst

NOW = datetime(2026, 12, 12, 12, tzinfo=UTC)
ACCOUNT = "111111111111"
KEY = fakes.aws_key_id()
AWS_SECRET = fakes.aws_secret()
TENANT = entra_burst.TENANT
APP = entra_burst.APP_ID
FAKE_ACCESS_TOKEN = "eyJ0eXAi.fake-access-token.not-real"  # fake, labelled


# -- Grading ----------------------------------------------------------------------------------

R, I = Retest, Inventory  # noqa: E741 - short names keep the table readable


@pytest.mark.parametrize(
    ("retest", "inventory", "verdict"),
    [
        (R.ACCEPTED, I.GONE, Verdict.ALIVE),  # the provider's own answer wins
        (R.ACCEPTED, I.UNKNOWN, Verdict.ALIVE),
        (R.REFUSED, I.ACTIVE, Verdict.ALIVE),  # still listed as usable: not dead
        (R.NOT_RUN, I.ACTIVE, Verdict.ALIVE),
        (R.REFUSED, I.GONE, Verdict.DEAD),
        (R.REFUSED, I.INACTIVE, Verdict.DEAD),
        (R.REFUSED, I.EXPIRED, Verdict.DEAD),
        (R.REFUSED, I.NONE_EXISTS, Verdict.DEAD),
        (R.REFUSED, I.UNKNOWN, Verdict.POSSIBLE),
        (R.NOT_RUN, I.GONE, Verdict.POSSIBLE),
        (R.UNKNOWN, I.INACTIVE, Verdict.POSSIBLE),
        (R.NOT_RUN, I.UNKNOWN, Verdict.UNKNOWN),
        (R.NOT_RUN, I.NONE_EXISTS, Verdict.UNKNOWN),
        (R.UNKNOWN, I.UNKNOWN, Verdict.UNKNOWN),
    ],
)
def test_grade(retest: Retest, inventory: Inventory, verdict: Verdict) -> None:
    assert grade(retest, inventory, None)[0] is verdict


def test_success_after_the_cutover_stops_a_dead_verdict() -> None:
    logs = LogUse(successes_after_cutover=2, failures_after_cutover=3, events=5)
    verdict, reasons = grade(R.REFUSED, I.GONE, logs)
    assert verdict is Verdict.POSSIBLE
    assert any("2 successful use(s) after the cut-over" in r for r in reasons)
    assert any("someone is still trying" in r for r in reasons)


def test_log_use_counts_around_the_cutover() -> None:
    def ev(minutes: int, result: Result, responder: bool = False) -> Event:
        return Event(
            time=NOW + timedelta(minutes=minutes),
            source="cloudtrail",
            action="s3:ListBuckets",
            result=result,
            credential_id=KEY,
            responder=responder,
        )

    events = [
        ev(-30, Result.SUCCESS),
        ev(5, Result.DENIED),
        ev(6, Result.ERROR),
        ev(7, Result.SUCCESS, responder=True),  # Reflex's own call: left out
    ]
    use = log_use(events, KEY, NOW)
    assert use.last_success == NOW - timedelta(minutes=30)
    assert (use.successes_after_cutover, use.failures_after_cutover, use.events) == (0, 2, 3)


# -- AWS retest -------------------------------------------------------------------------------


def _sts(response: dict[str, Any] | None = None, error: str | None = None) -> rt.StsFactory:
    def factory(key_id: str, secret: Secret, user_agent: str) -> Any:
        assert key_id == KEY
        assert secret.reveal() == AWS_SECRET
        assert user_agent.startswith("reflex/")
        client = boto3.client(
            "sts", region_name="us-east-1", aws_access_key_id=key_id,
            aws_secret_access_key=secret.reveal(),
        )  # fmt: skip
        stub = Stubber(client)
        if error:
            stub.add_client_error("get_caller_identity", error, "fake", 403)
        else:
            stub.add_response("get_caller_identity", response or {})
        stub.activate()
        return client

    return factory


def test_aws_retest_accepted() -> None:
    arn = f"arn:aws:iam::{ACCOUNT}:user/ci-bot"
    ok = {"UserId": "AIDAFAKE", "Account": ACCOUNT, "Arn": arn}
    result = rt.aws(KEY, Secret(AWS_SECRET), "case", sts=_sts(ok))
    assert result.outcome is Retest.ACCEPTED
    assert arn in result.note


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        ("InvalidClientTokenId", Retest.REFUSED),
        ("UnrecognizedClientException", Retest.REFUSED),
        ("SignatureDoesNotMatch", Retest.REFUSED),
        ("Throttling", Retest.UNKNOWN),
    ],
)
def test_aws_retest_errors(code: str, outcome: Retest) -> None:
    result = rt.aws(KEY, Secret(AWS_SECRET), "case", sts=_sts(error=code))
    assert (result.outcome, result.code) == (outcome, code)
    assert AWS_SECRET not in repr(result)


# -- Entra retest -----------------------------------------------------------------------------


def _token_endpoint(status: int, body: dict[str, Any]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
        form = dict(httpx.QueryParams(request.content.decode()))
        assert form == {
            "client_id": APP,
            "client_secret": entra_burst.SECRET,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler)


def test_entra_retest_accepted_drops_the_token() -> None:
    body = {"token_type": "Bearer", "expires_in": 3599, "access_token": FAKE_ACCESS_TOKEN}
    result = rt.entra(TENANT, APP, Secret(entra_burst.SECRET), "case", _token_endpoint(200, body))
    assert result.outcome is Retest.ACCEPTED
    assert FAKE_ACCESS_TOKEN not in repr(result)


@pytest.mark.parametrize(
    ("status", "body", "outcome", "code"),
    [
        (401, {"error": "invalid_client", "error_codes": [7000215]}, Retest.REFUSED,
         "AADSTS7000215"),
        (401, {"error": "invalid_client", "error_codes": [7000222]}, Retest.REFUSED,
         "AADSTS7000222"),
        (400, {"error": "unauthorized_client", "error_codes": [7000112]}, Retest.REFUSED,
         "AADSTS7000112"),
        (400, {"error": "invalid_scope", "error_codes": [70011]}, Retest.UNKNOWN, "AADSTS70011"),
        (503, {}, Retest.UNKNOWN, "HTTP503"),
    ],
)  # fmt: skip
def test_entra_retest_errors(status: int, body: dict[str, Any], outcome: Retest, code: str) -> None:
    result = rt.entra(
        TENANT, APP, Secret(entra_burst.SECRET), "case", _token_endpoint(status, body)
    )
    assert (result.outcome, result.code) == (outcome, code)


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("POST", f"https://login.microsoftonline.com/{TENANT}/oauth2/token"),  # v1 endpoint
        ("POST", f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/devicecode"),
        ("GET", f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"),
        ("POST", f"https://evil.example/{TENANT}/oauth2/v2.0/token"),
        ("POST", "https://graph.microsoft.com/v1.0/applications"),
    ],
)
def test_the_probe_allowlist_is_one_endpoint(method: str, url: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_probe_http(method, url)
    check_probe_http("POST", f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token")
    check_probe_http(
        "POST", "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
    )


# -- GitHub retest ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "outcome"),
    [(200, Retest.ACCEPTED), (401, Retest.REFUSED), (403, Retest.UNKNOWN)],
)
def test_github_retest(status: int, outcome: Retest) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.github.com/user"
        assert request.headers["Authorization"] == f"Bearer {github_burst.TOKEN}"
        return httpx.Response(status, json={"login": "dana"} if status == 200 else {})

    result = rt.github(Secret(github_burst.TOKEN), "case", httpx.MockTransport(handler))
    assert result.outcome is outcome
    assert github_burst.TOKEN not in repr(result)


# -- Inventory --------------------------------------------------------------------------------


class FakeAws:
    """A fake AWS hub and account: answers the calls inventory makes, or raises CallError."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def call(self, service: str, op: str, *, region: str | None = None, **params: Any) -> Any:
        self.calls.append(f"{service}:{op}")
        answer = self.answers[f"{service}:{op}"]
        if isinstance(answer, CallError):
            raise answer
        return answer

    def for_account(self, account: str) -> FakeAws:
        assert account == ACCOUNT
        return self


def _aws(keys: Any, last_used: Any = None) -> FakeAws:
    return FakeAws(
        {
            "sts:GetAccessKeyInfo": {"Account": ACCOUNT},
            "iam:GetAccessKeyLastUsed": last_used or {"UserName": "ci-bot"},
            "iam:ListAccessKeys": keys,
        }
    )


@pytest.mark.parametrize(
    ("keys", "state"),
    [
        ({"AccessKeyMetadata": [{"AccessKeyId": KEY, "Status": "Active"}]}, Inventory.ACTIVE),
        ({"AccessKeyMetadata": [{"AccessKeyId": KEY, "Status": "Inactive"}]}, Inventory.INACTIVE),
        ({"AccessKeyMetadata": []}, Inventory.GONE),
        (CallError("NoSuchEntity"), Inventory.GONE),
        (CallError("AccessDenied"), Inventory.UNKNOWN),
    ],
)
def test_aws_inventory(keys: Any, state: Inventory) -> None:
    assert inv.aws(_aws(keys), KEY).state is state


def test_aws_inventory_gaps() -> None:
    no_map = FakeAws({"sts:GetAccessKeyInfo": CallError("AccessDenied")})
    assert inv.aws(no_map, KEY).state is Inventory.UNKNOWN
    deleted = _aws({}, last_used=CallError("NoSuchEntity"))
    assert inv.aws(deleted, KEY).state is Inventory.GONE
    known_user = _aws({"AccessKeyMetadata": []})
    assert inv.aws(known_user, KEY, user="ci-bot").state is Inventory.GONE
    assert "iam:GetAccessKeyLastUsed" not in known_user.calls


class FakeGraph:
    def __init__(self, app: Any, sp: Any = None) -> None:
        self.app, self.sp = app, sp or {"accountEnabled": True}

    def get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        answer = self.sp if "servicePrincipals" in url else self.app
        if isinstance(answer, CallError):
            raise answer
        return httpx.Response(200, json=answer)


def _secret(end: datetime | None) -> dict[str, Any]:
    return {
        "keyId": entra_burst.KEY_ID,
        "hint": entra_burst.SECRET[:3],
        "endDateTime": end.isoformat().replace("+00:00", "Z") if end else None,
    }


@pytest.mark.parametrize(
    ("graph", "state"),
    [
        (FakeGraph({"passwordCredentials": [_secret(NOW + timedelta(days=30))]}), I.ACTIVE),
        (FakeGraph({"passwordCredentials": [_secret(None)]}), I.ACTIVE),
        (FakeGraph({"passwordCredentials": [_secret(NOW + timedelta(days=30))]},
                   {"accountEnabled": False}), I.INACTIVE),
        (FakeGraph({"passwordCredentials": [_secret(NOW - timedelta(days=1))]}), I.EXPIRED),
        (FakeGraph({"passwordCredentials": []}), I.GONE),
        (FakeGraph(CallError("Request_ResourceNotFound")), I.GONE),
        (FakeGraph(CallError("Authorization_RequestDenied")), I.UNKNOWN),
    ],
)  # fmt: skip
def test_entra_inventory(graph: FakeGraph, state: Inventory) -> None:
    assert inv.entra(graph, APP, NOW, hint=entra_burst.SECRET[:3]).state is state
    assert inv.entra(graph, APP, NOW, key_id=entra_burst.KEY_ID).state is state


def test_github_inventory() -> None:
    assert inv.github("github_classic_pat").state is Inventory.NONE_EXISTS
    assert inv.github("github_fine_grained_pat").state is Inventory.UNKNOWN


# -- Putting it together ----------------------------------------------------------------------


def test_prove_dead_records_the_probe_without_the_secret(tmp_path: Path) -> None:
    intake = read_credential(
        f"AWS_ACCESS_KEY_ID={KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n", keep_aws_secret=True
    )
    assert intake.secret is not None
    retested = rt.aws(KEY, intake.secret, "case", sts=_sts(error="InvalidClientTokenId"))
    ledger = Ledger(tmp_path / "ledger.jsonl")
    result = prove_dead(
        intake.ref, retest=retested, inventory=inv.aws(_aws({"AccessKeyMetadata": []}), KEY),
        logs=LogUse(events=0), cutover=NOW, now=NOW, ledger=ledger,
    )  # fmt: skip
    assert result.verdict is Verdict.DEAD
    assert result.retested_and_refused
    assert [e.kind for e in result.evidence] == ["retest", "inventory", "logs"]
    assert verify(tmp_path / "ledger.jsonl").ok
    text = (tmp_path / "ledger.jsonl").read_text("utf-8") + result.model_dump_json()
    assert AWS_SECRET not in text


def test_intake_drops_the_aws_secret_unless_a_retest_needs_it() -> None:
    text = f"AWS_ACCESS_KEY_ID={KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n"
    assert read_credential(text).secret is None
    kept = read_credential(text, keep_aws_secret=True).secret
    assert kept is not None
    assert kept.reveal() == AWS_SECRET
    assert read_credential(KEY, keep_aws_secret=True).secret is None


# -- CLI --------------------------------------------------------------------------------------


def test_cli_github_without_probe_is_unknown(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["heal", "verify", "--stdin", "--out", str(tmp_path)], input=github_burst.TOKEN
    )
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert ": UNKNOWN" in result.output


@pytest.mark.parametrize(("status", "verdict", "code"), [(401, "DEAD", 0), (200, "ALIVE", 7)])
def test_cli_github_with_probe(
    status: int, verdict: str, code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = rt.github

    def stubbed(token: Secret, case_id: str, transport: Any = None) -> rt.RetestResult:
        mock = httpx.MockTransport(lambda r: httpx.Response(status, json={"login": "dana"}))
        return real(token, case_id, mock)

    monkeypatch.setattr(rt, "github", stubbed)
    result = CliRunner().invoke(
        app,
        ["heal", "verify", "--stdin", "--probe", "--out", str(tmp_path)],
        input=github_burst.TOKEN,
    )
    assert result.exit_code == code, result.output
    assert f": {verdict}" in result.output
    assert EXIT_ALIVE == 7
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert github_burst.TOKEN not in path.read_text("utf-8")
    [saved] = list(tmp_path.rglob("prove-dead.json"))
    assert json.loads(saved.read_text("utf-8"))["retest"] in ("refused", "accepted")
