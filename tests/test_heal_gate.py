"""The v0.5 release gate (BUILD_PLAN 20.7), offline: stubbed APIs, in-memory fakes, the v0.2
fixtures and the v0.4 gate run. Every credential here is fake."""

from __future__ import annotations

import ast
import itertools
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import httpx
import pytest
from botocore.stub import Stubber
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.cli import EXIT_ALIVE, EXIT_SIGNALS, app
from reflex_responder.heal import debt as dbt
from reflex_responder.heal import inventory as inv
from reflex_responder.heal import retest as rt
from reflex_responder.heal.inventory import InventoryResult
from reflex_responder.heal.prove import Inventory, LogUse, Retest, Verdict, grade
from reflex_responder.heal.verify import RESULT_FILE, prove_dead, save
from reflex_responder.intake import CredentialKind, Secret, build_ref
from reflex_responder.react.state import State
from reflex_responder.safety import ALLOWED_AWS_OPS
from reflex_responder.sources.base import CallError
from tests import aws_fixture as fx
from tests import entra_burst, fakes, github_burst, sense_logs
from tests.react_fakes import FakeAccount
from tests.test_react_gate import GATE, Run, contain

ROOT = Path(__file__).resolve().parents[1]
HEAL_SRC = ROOT / "src" / "reflex_responder" / "heal"
NOW = datetime(2026, 12, 12, 12, tzinfo=UTC)
AWS_SECRET = fakes.aws_secret()
FAKE_ACCESS_TOKEN = "eyJ0eXAi.fake-access-token-from-a-working-secret.not-real"  # fake


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Run]:
    return {s.name: contain(s, tmp_path_factory.mktemp(s.name)) for s in GATE}


# -- Prove dead: every grade, and never a false "dead" ----------------------------------------


@pytest.mark.parametrize(
    ("retest", "inventory", "successes"),
    list(itertools.product(Retest, Inventory, (0, 1))),
)
def test_gate_a_working_credential_is_never_dead(
    retest: Retest, inventory: Inventory, successes: int
) -> None:
    verdict, reasons = grade(retest, inventory, LogUse(successes_after_cutover=successes))
    assert reasons
    if retest is Retest.ACCEPTED or inventory is Inventory.ACTIVE:
        assert verdict is Verdict.ALIVE
    if verdict is Verdict.DEAD:
        assert retest is Retest.REFUSED
        assert inventory in (*inv_dead(), Inventory.NONE_EXISTS)
        assert successes == 0


def inv_dead() -> tuple[Inventory, ...]:
    return (Inventory.GONE, Inventory.INACTIVE, Inventory.EXPIRED)


# -- Retest refused: each v0.2 attack credential after its action and a stubbed delete --------


class FakeHub:
    """The read-only inventory calls, answered from the v0.4 gate's fake account."""

    def __init__(self, account: FakeAccount) -> None:
        self.account = account

    def call(self, service: str, op: str, *, region: str | None = None, **p: Any) -> Any:
        assert f"{service}:{op}" in ALLOWED_AWS_OPS
        if op == "GetAccessKeyInfo":
            return {"Account": self.account.account}
        if op == "GetAccessKeyLastUsed":
            if p["AccessKeyId"] not in self.account.owner:
                raise CallError("NoSuchEntity")
            return {"UserName": self.account.owner[p["AccessKeyId"]]}
        if op == "ListAccessKeys":
            return self.account.list_access_keys(**p)
        raise AssertionError(op)

    def for_account(self, account: str) -> FakeHub:
        assert account == self.account.account
        return self


def _sts_from(account: FakeAccount) -> rt.StsFactory:
    """STS answers as AWS would for the key's current state in the fake account."""

    def factory(key_id: str, secret: Secret, user_agent: str) -> Any:
        client = boto3.client("sts", region_name="us-east-1", aws_access_key_id=key_id,
                              aws_secret_access_key=secret.reveal())  # fmt: skip
        stub = Stubber(client)
        user = account.owner.get(key_id)
        if user and account.status.get(key_id, "Active") == "Active":
            arn = f"arn:aws:iam::{account.account}:user/{user}"
            stub.add_response("get_caller_identity", {"UserId": "AIDAFAKE", "Account":
                              account.account, "Arn": arn})  # fmt: skip
        else:
            stub.add_client_error("get_caller_identity", "InvalidClientTokenId", "fake", 403)
        stub.activate()
        return client

    return factory


AWS_ATTACKS = {"aws-burst": fx.KEY, "honey": sense_logs.DECOY_KEY, "llmjacking": sense_logs.AI_KEY}


@pytest.mark.parametrize("name", sorted(AWS_ATTACKS))
def test_gate_aws_retested_and_refused(name: str, runs: dict[str, Run]) -> None:
    key = AWS_ATTACKS[name]
    account = runs[name].account
    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, key)
    assert account.status[key] == "Inactive"  # the v0.4 action

    still = rt.aws(key, Secret(AWS_SECRET), "gate", sts=_sts_from(account))
    assert still.outcome is Retest.REFUSED  # inactive keys are refused already

    del account.owner[key]  # the stubbed delete: a human ran delete-access-key
    result = prove_dead(
        ref, retest=rt.aws(key, Secret(AWS_SECRET), "gate", sts=_sts_from(account)),
        inventory=inv.aws(FakeHub(account), key), logs=None, cutover=None, now=NOW,
    )  # fmt: skip
    assert result.verdict is Verdict.DEAD
    assert result.retested_and_refused
    assert result.inventory is Inventory.GONE


def test_gate_an_active_aws_key_is_alive(runs: dict[str, Run]) -> None:
    account = FakeAccount("111111111111", {fx.KEY: fx.USER})
    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, fx.KEY)
    result = prove_dead(
        ref, retest=rt.aws(fx.KEY, Secret(AWS_SECRET), "gate", sts=_sts_from(account)),
        inventory=inv.aws(FakeHub(account), fx.KEY), logs=None, cutover=None, now=NOW,
    )  # fmt: skip
    assert result.verdict is Verdict.ALIVE


def _token_endpoint(deleted: bool) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if deleted:
            return httpx.Response(401, json={"error": "invalid_client", "error_codes": [7000215]})
        return httpx.Response(200, json={"access_token": FAKE_ACCESS_TOKEN, "expires_in": 3599})

    return httpx.MockTransport(handler)


class FakeGraph:
    def __init__(self, keys: list[str]) -> None:
        self.keys = keys

    def get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        if "servicePrincipals" in url:
            return httpx.Response(200, json={"accountEnabled": True})
        creds = [{"keyId": k, "endDateTime": None} for k in self.keys]
        return httpx.Response(200, json={"passwordCredentials": creds})


def test_gate_entra_retested_and_refused() -> None:
    secret = Secret(entra_burst.SECRET)
    graph = FakeGraph([entra_burst.KEY_ID, entra_burst.OTHER_KEY])
    alive = prove_dead(
        entra_burst.REF,
        retest=rt.entra(entra_burst.TENANT, entra_burst.APP_ID, secret, "gate",
                        _token_endpoint(deleted=False)),
        inventory=inv.entra(graph, entra_burst.APP_ID, NOW, key_id=entra_burst.KEY_ID),
        logs=None, cutover=None, now=NOW,
    )  # fmt: skip
    assert alive.verdict is Verdict.ALIVE
    assert FAKE_ACCESS_TOKEN not in alive.model_dump_json()

    graph.keys.remove(entra_burst.KEY_ID)  # the stubbed `az ad app credential delete`
    dead = prove_dead(
        entra_burst.REF,
        retest=rt.entra(entra_burst.TENANT, entra_burst.APP_ID, secret, "gate",
                        _token_endpoint(deleted=True)),
        inventory=inv.entra(graph, entra_burst.APP_ID, NOW, key_id=entra_burst.KEY_ID),
        logs=None, cutover=None, now=NOW,
    )  # fmt: skip
    assert dead.verdict is Verdict.DEAD
    assert dead.retested_and_refused


def test_gate_github_retested_and_refused() -> None:
    revoked = httpx.MockTransport(lambda r: httpx.Response(401, json={"message": "Bad"}))
    result = prove_dead(
        github_burst.REF, retest=rt.github(Secret(github_burst.TOKEN), "gate", revoked),
        inventory=inv.github("github_classic_pat"), logs=None, cutover=None, now=NOW,
    )  # fmt: skip
    assert result.verdict is Verdict.DEAD
    assert result.retested_and_refused


# -- Debt: every open item from the v0.4 gate run, oldest first, nothing closed ---------------


def _one_state(runs: dict[str, Run], folder: Path) -> State:
    state = State(folder)
    for r in runs.values():
        for a in r.state.actions.values():
            state.actions[a.id] = a.model_copy(deep=True)
    state.save()
    return State(folder)


def test_gate_debt_lists_the_v04_run(runs: dict[str, Run], tmp_path: Path) -> None:
    state = _one_state(runs, tmp_path / "state")
    applied = [a for a in state.actions.values() if a.status == "applied"]
    assert len(applied) == 5

    debt = dbt.gather(now=NOW, state=state.folder)
    assert [i.opened_at for i in debt.items] == sorted(i.opened_at for i in debt.items)
    kinds = sorted((i.credential, i.kind.value) for i in debt.items)
    assert kinds == sorted([
        (fx.KEY, "contained-not-proven-dead"),
        (sense_logs.DECOY_KEY, "contained-not-proven-dead"),
        (sense_logs.AI_KEY, "contained-not-proven-dead"),
        (sense_logs.CI_SESSION, "containment-policy-left"),
        (entra_burst.KEY_ID, "contained-not-proven-dead"),
    ])  # fmt: skip
    assert len(debt.gaps) == 2  # no heal folder, no cases folder: said, never "clean"

    # Close two items with evidence: one proven dead, one undone.
    heal = tmp_path / "heal"
    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, fx.KEY)
    gone = InventoryResult(Inventory.GONE, "iam:ListAccessKeys")
    refused = rt.RetestResult(Retest.REFUSED, "sts:GetCallerIdentity", "InvalidClientTokenId")
    proof = prove_dead(ref, retest=refused, inventory=gone, logs=None, cutover=None, now=NOW,
                       credential_id=fx.KEY)  # fmt: skip
    save(proof, heal / "aws-burst")
    session = next(a for a in state.actions.values() if a.credential == sense_logs.CI_SESSION)
    session.status = "undone"
    state.save()

    after = dbt.gather(now=NOW, state=state.folder, heal=heal)
    open_creds = {i.credential for i in after.items}
    assert fx.KEY not in open_creds
    assert sense_logs.CI_SESSION not in open_creds
    assert open_creds == {sense_logs.DECOY_KEY, sense_logs.AI_KEY, entra_burst.KEY_ID}


def test_gate_debt_alive_and_left_inactive(tmp_path: Path) -> None:
    heal = tmp_path / "heal"
    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, fx.KEY)
    inactive = InventoryResult(Inventory.INACTIVE, "iam:ListAccessKeys")
    refused = rt.RetestResult(Retest.REFUSED, "sts:GetCallerIdentity", "InvalidClientTokenId")
    save(prove_dead(ref, retest=refused, inventory=inactive, logs=None, cutover=None,
                    now=NOW - timedelta(days=3), credential_id=fx.KEY), heal / "a")  # fmt: skip
    gh = prove_dead(
        github_burst.REF,
        retest=rt.RetestResult(Retest.ACCEPTED, "github:GET /user"),
        inventory=inv.github("github_classic_pat"),
        logs=None,
        cutover=None,
        now=NOW,
    )
    save(gh, heal / "b")  # fmt: skip

    debt = dbt.gather(now=NOW, heal=heal)
    assert [i.kind for i in debt.items] == [dbt.DebtKind.LEFT_INACTIVE, dbt.DebtKind.ALIVE]
    assert debt.alive
    out = tmp_path / "out"
    result = CliRunner().invoke(app, [
        "debt", "--heal", str(heal), "--state", str(tmp_path / "x"),
        "--cases", str(tmp_path / "y"), "--out", str(out),
    ])  # fmt: skip
    assert result.exit_code == EXIT_ALIVE, result.output
    page = (out / "debt.html").read_text("utf-8")
    assert "still works" in page
    assert "<script" not in page
    assert "Left inactive" in (out / "debt.md").read_text("utf-8")


def test_gate_debt_cases_children_and_age(tmp_path: Path) -> None:
    from reflex_responder.models import Case, Child, CredentialSummary, Identity

    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, fx.KEY)
    case = Case(
        case_id="RFX-20261201-0a0a", created_at=NOW - timedelta(days=10),
        reflex_version="0.4.0", credential=CredentialSummary.from_ref(ref),
        window_start=NOW - timedelta(days=100), window_end=NOW - timedelta(days=10),
        identity=Identity(provider="aws", account="111111111111", principal_id="AIDAFAKE",
                          principal_name=fx.USER, principal_type="IAMUser", status="active",
                          credential_created_at=NOW - timedelta(days=200)),
        children=[
            Child(kind="access_key", id="AKIA" + "000000088EXAMPLE", still_exists=True),
            Child(kind="login_profile", id=fx.USER, still_exists=None),
            Child(kind="role_session", id="s-1", still_exists=False),  # gone: closed
        ],
    )  # fmt: skip
    folder = tmp_path / "cases" / case.case_id
    folder.mkdir(parents=True)
    (folder / "case.json").write_text(case.model_dump_json(), encoding="utf-8")
    debt = dbt.gather(now=NOW, cases=tmp_path / "cases", max_age=timedelta(days=90))
    kinds = [i.kind for i in debt.items]
    assert kinds.count(dbt.DebtKind.CHILD) == 2
    assert kinds.count(dbt.DebtKind.TOO_OLD) == 1
    assert any("not confirmed gone" in i.title for i in debt.items)


def test_gate_nothing_open_exits_zero(tmp_path: Path) -> None:
    for name in ("state", "cases", "heal"):
        (tmp_path / name).mkdir()
    result = CliRunner().invoke(app, ["debt", "--state", str(tmp_path / "state"), "--cases",
                                      str(tmp_path / "cases"), "--heal", str(tmp_path / "heal"),
                                      "--out", str(tmp_path)])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "0 open item(s)" in result.output


# -- Read-only: no Heal code path can write ---------------------------------------------------


def _heal_modules() -> Iterator[tuple[Path, ast.Module]]:
    for path in sorted(HEAL_SRC.glob("*.py")):
        yield path, ast.parse(path.read_text("utf-8"))


FORBIDDEN_IMPORTS = {
    "reflex_responder.react.aws",
    "reflex_responder.react.entra",
    "reflex_responder.react.executors",
    "reflex_responder.react.queue",
}
FORBIDDEN_NAMES = {"install_aws_contain_guard", "check_http_contain", "contain_client",
                   "botocore_contain_guard", "check_aws_contain_op"}  # fmt: skip


def test_gate_heal_imports_no_write_path() -> None:
    for path, tree in _heal_modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert node.module not in FORBIDDEN_IMPORTS, path.name
                assert not {a.name for a in node.names} & FORBIDDEN_NAMES, path.name
            if isinstance(node, ast.Name):
                assert node.id not in FORBIDDEN_NAMES, path.name


def test_gate_every_heal_aws_call_is_on_the_read_allowlist() -> None:
    calls = 0
    for path, tree in _heal_modules():
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "call" and len(node.args) >= 2
                    and all(isinstance(a, ast.Constant) for a in node.args[:2])):  # fmt: skip
                service, op = (a.value for a in node.args[:2])  # type: ignore[attr-defined]
                assert f"{service}:{op}" in ALLOWED_AWS_OPS, (path.name, service, op)
                calls += 1
    assert calls >= 3


def test_gate_heal_http_is_get_or_the_one_probe() -> None:
    for path, tree in _heal_modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("post", "patch", "put",
                                                                  "delete"):  # fmt: skip
                assert path.name == "retest.py", (path.name, node.attr)
                assert node.attr == "post", (path.name, node.attr)


# -- Only the three retests use the old secret, and only with --probe -------------------------


@pytest.fixture
def offline_heal(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """Stub every provider read, and count the retests."""
    counts = {"aws": 0, "entra": 0, "github": 0}
    monkeypatch.setattr(cli, "azure_tokens", lambda tenant: lambda host: "fake-reflex-token")
    monkeypatch.setattr(inv, "aws", lambda hub, key, user=None: InventoryResult(
        Inventory.GONE, "iam:ListAccessKeys"))  # fmt: skip
    monkeypatch.setattr(inv, "entra", lambda graph, app, now, **kw: InventoryResult(
        Inventory.ACTIVE, "graph:applications.passwordCredentials"))  # fmt: skip

    real_aws, real_entra, real_github = rt.aws, rt.entra, rt.github

    def aws(key_id: str, secret: Secret, case_id: str, sts: Any = None) -> rt.RetestResult:
        counts["aws"] += 1
        return real_aws(key_id, secret, case_id, sts=_sts_from(FakeAccount("111111111111", {})))

    def entra(tenant: str, app_id: str, secret: Secret, case_id: str,
              transport: Any = None) -> rt.RetestResult:  # fmt: skip
        counts["entra"] += 1
        return real_entra(tenant, app_id, secret, case_id, _token_endpoint(deleted=False))

    def github(token: Secret, case_id: str, transport: Any = None) -> rt.RetestResult:
        counts["github"] += 1
        return real_github(token, case_id, httpx.MockTransport(lambda r: httpx.Response(401)))

    monkeypatch.setattr(rt, "aws", aws)
    monkeypatch.setattr(rt, "entra", entra)
    monkeypatch.setattr(rt, "github", github)
    return counts


def _verify(tmp_path: Path, which: str, probe: bool) -> Any:
    args = ["heal", "verify", "--stdin", "--out", str(tmp_path)] + (["--probe"] if probe else [])
    if which == "aws":
        text = f"AWS_ACCESS_KEY_ID={fx.KEY}\nAWS_SECRET_ACCESS_KEY={AWS_SECRET}\n"
    elif which == "entra":
        text = entra_burst.SECRET
        args += ["--entra-tenant", entra_burst.TENANT, "--app-id", entra_burst.APP_ID,
                 "--key-id", entra_burst.KEY_ID]  # fmt: skip
    else:
        text = github_burst.TOKEN
    return CliRunner().invoke(app, args, input=text)


@pytest.mark.parametrize("which", ["aws", "entra", "github"])
def test_gate_no_retest_without_probe(which: str, offline_heal: dict[str, int],
                                      tmp_path: Path) -> None:  # fmt: skip
    result = _verify(tmp_path, which, probe=False)
    assert result.exit_code in (EXIT_SIGNALS, EXIT_ALIVE), result.output
    assert offline_heal == {"aws": 0, "entra": 0, "github": 0}


@pytest.mark.parametrize("which", ["aws", "entra", "github"])
def test_gate_probe_runs_one_retest_and_records_it(which: str, offline_heal: dict[str, int],
                                                   tmp_path: Path) -> None:  # fmt: skip
    _verify(tmp_path, which, probe=True)
    assert offline_heal[which] == 1
    assert sum(offline_heal.values()) == 1
    [ledger] = list(tmp_path.rglob("ledger.jsonl"))
    entries = [json.loads(x) for x in ledger.read_text("utf-8").splitlines()]
    assert sum(1 for e in entries if e.get("service") == "probe") == 1


# -- Secret hygiene: a token from a working Entra secret never reaches a file -----------------


def test_gate_a_working_entra_secret_leaves_no_token_behind(
    offline_heal: dict[str, int], tmp_path: Path
) -> None:
    result = _verify(tmp_path, "entra", probe=True)
    assert result.exit_code == EXIT_ALIVE, result.output
    assert FAKE_ACCESS_TOKEN not in result.output
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert any(p.name == RESULT_FILE for p in files)
    for p in files:
        text = p.read_text("utf-8")
        assert FAKE_ACCESS_TOKEN not in text, p.name
        assert entra_burst.SECRET not in text, p.name
    assert not re.search(r"eyJ[\w-]{10,}", "".join(p.read_text("utf-8") for p in files))


def test_gate_no_secret_in_any_heal_output(offline_heal: dict[str, int], tmp_path: Path) -> None:
    for which in ("aws", "entra", "github"):
        _verify(tmp_path / which, which, probe=True)
    blob = "".join(p.read_text("utf-8") for p in tmp_path.rglob("*") if p.is_file())
    for secret in (AWS_SECRET, entra_burst.SECRET, github_burst.TOKEN, FAKE_ACCESS_TOKEN):
        assert secret not in blob
