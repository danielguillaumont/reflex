"""v0.4 R1: the write rails. Nothing here touches a real account: executors are fakes."""

from __future__ import annotations

import ast
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber
from typer.testing import CliRunner

from reflex_responder import safety
from reflex_responder.cli import EXIT_ACTION, EXIT_ERROR, app
from reflex_responder.models import Severity
from reflex_responder.react.queue import apply_due, approve, enqueue, undo, veto
from reflex_responder.react.state import STOP_ENV, STOP_FILE, PendingAction, State
from reflex_responder.react.targets import resolve
from reflex_responder.safety import ReadOnlyViolation, WriteNotAllowed
from reflex_responder.sense.alerts import group
from reflex_responder.sense.baseline import Baseline
from reflex_responder.sense.signals import Signal
from reflex_responder.shadow.engine import Decision, decide
from reflex_responder.shadow.policy import Policy, load
from reflex_responder.sources.http import check_http

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
TODAY = date(2026, 12, 12)
NOW = datetime(2026, 12, 12, 12, tzinfo=UTC)
ACCOUNT = "111111111111"
TENANT = "00000000-0000-4000-8000-000000000001"
KEY = "AKIA" + "000000042EXAMPLE"  # fake, labelled
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/deploy/ci-bot"
FAKE_SECRET = "x" * 40  # fake, labelled: never a real secret

REACT = f"""version: 1
mode: react
scope:
  aws_accounts: ["{ACCOUNT}"]
  entra_tenants: ["{TENANT}"]
caps: {{per_hour: 2, per_day: 3}}
never:
  principals: ["arn:aws:iam::*:role/Reflex*", "*break-glass*"]
  credentials: []
policies:
  - name: aws-keys
    when: {{detectors: [RFX-S-001, RFX-S-002], provider: aws}}
    do: aws.deactivate_access_key
  - name: aws-sessions
    when: {{detectors: [RFX-S-004]}}
    do: aws.revoke_role_sessions
  - name: entra-decoy
    when: {{detectors: [RFX-S-001], provider: entra}}
    do: entra.disable_service_principal
  - name: github
    when: {{detectors: [RFX-S-001, RFX-S-002], provider: github}}
    do: github.revoke_token
"""


def _policy(tmp_path: Path, text: str = REACT, name: str = "react.yaml") -> Policy:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return load(path, today=TODAY)


def _decision(
    n: int = 1,
    *,
    principal: str | None = USER_ARN,
    credential: str = KEY,
    source: str = "cloudtrail",
    detector: str = "RFX-S-001",
    policy: Policy,
) -> Decision:
    signal = Signal(
        detector=detector,
        title="t",
        credential=credential,
        principal=principal,
        source=source,
        time=NOW - timedelta(hours=1, minutes=n),
        severity=Severity.CRITICAL,
        reason="r.",
        first_event=NOW - timedelta(hours=1, minutes=n),
    )
    [d] = decide(group([signal]), policy, Baseline())
    return d


class FakeAccount:
    """A fake AWS account holding access key status. No network, no boto3."""

    def __init__(self, fail: bool = False, sticky: bool = False) -> None:
        self.keys: dict[str, str] = {}
        self.calls: list[str] = []
        self.fail = fail
        self.sticky = sticky  # the change doesn't take (verify-after must catch it)

    def read(self, action: PendingAction) -> dict[str, Any]:
        self.calls.append("read")
        return {"Status": self.keys.get(str(action.target.access_key_id), "Active")}

    def apply(self, action: PendingAction) -> None:
        self.calls.append("apply")
        if self.fail:
            raise RuntimeError("AccessDenied (fake)")
        if not self.sticky:
            self.keys[str(action.target.access_key_id)] = "Inactive"

    def undo(self, action: PendingAction) -> None:
        self.calls.append("undo")
        assert action.before is not None
        self.keys[str(action.target.access_key_id)] = action.before["Status"]

    def contained(self, action: PendingAction, state: dict[str, Any]) -> bool:
        return state.get("Status") == "Inactive"


def _queued(
    tmp_path: Path, policy: Policy, decisions: list[Decision]
) -> tuple[State, list[PendingAction]]:
    state = State(tmp_path / "state")
    added = enqueue(decisions, policy, state, now=NOW)
    state.save()
    return state, added


LATER = NOW + timedelta(minutes=16)
NO_ENV: dict[str, str] = {}


# -- Policy -----------------------------------------------------------------------------------


def test_react_policy_scope(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    assert p.acts
    assert p.scope is not None
    assert p.scope.covers("aws", ACCOUNT)
    assert not p.scope.covers("aws", "222222222222")
    assert p.scope.covers("entra", TENANT.upper())
    assert not p.scope.covers("github", "my-org")
    assert not p.scope.covers("aws", None)


# -- Allowlists -------------------------------------------------------------------------------


@pytest.mark.parametrize("op", sorted(safety.WRITE_AWS_OPS))
def test_writes_are_never_on_the_read_only_allowlist(op: str) -> None:
    service, name = op.split(":")
    with pytest.raises(ReadOnlyViolation):
        safety.check_aws_op(service, name)


@pytest.mark.parametrize(
    ("op", "params"),
    [
        ("iam:DeleteUser", {"UserName": "u"}),
        ("iam:CreateAccessKey", {"UserName": "u"}),
        ("iam:DeleteAccessKey", {"AccessKeyId": KEY}),
        ("iam:AttachUserPolicy", {"UserName": "u", "PolicyArn": "arn:aws:iam::aws:policy/x"}),
        ("iam:PutUserPolicy", {"UserName": "u", "PolicyName": "Admin"}),
        ("iam:DeleteRolePolicy", {"RoleName": "r", "PolicyName": "SomeoneElses"}),
        ("s3:DeleteBucket", {"Bucket": "b"}),
    ],
)
def test_containment_allowlist_refuses(op: str, params: dict[str, str]) -> None:
    service, name = op.split(":")
    with pytest.raises(WriteNotAllowed, match="nothing was sent"):
        safety.check_aws_contain_op(service, name, params)


@pytest.mark.parametrize(
    ("op", "params"),
    [
        ("iam:UpdateAccessKey", {"AccessKeyId": KEY, "Status": "Inactive", "UserName": "u"}),
        ("iam:PutUserPolicy", {"UserName": "u", "PolicyName": "ReflexDenyAll"}),
        ("iam:DeleteRolePolicy", {"RoleName": "r", "PolicyName": "AWSRevokeOlderSessions"}),
        ("iam:GetRolePolicy", {"RoleName": "r", "PolicyName": "AWSRevokeOlderSessions"}),
        ("iam:ListAccessKeys", {"UserName": "u"}),
    ],
)
def test_containment_allowlist_allows(op: str, params: dict[str, str]) -> None:
    service, name = op.split(":")
    safety.check_aws_contain_op(service, name, params)


def _iam() -> Any:
    return boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id="AKIA" + "FAKEFAKEFAKEFAKE",  # fake, labelled
        aws_secret_access_key=FAKE_SECRET,
    )


def test_contain_guard_stops_a_write_before_botocore_sends_it() -> None:
    client = safety.install_aws_contain_guard(_iam())
    stub = Stubber(client)
    stub.add_response("delete_user", {}, {"UserName": "u"})
    stub.activate()
    with pytest.raises(WriteNotAllowed):
        client.delete_user(UserName="u")
    other = safety.install_aws_contain_guard(_iam())
    stub = Stubber(other)
    params = {"UserName": "u", "PolicyName": "Admin", "PolicyDocument": "{}"}
    stub.add_response("put_user_policy", {}, params)
    stub.activate()
    with pytest.raises(WriteNotAllowed, match="only writes its own policies"):
        other.put_user_policy(**params)


def test_contain_guard_lets_an_allowed_write_through() -> None:
    client = safety.install_aws_contain_guard(_iam())
    stub = Stubber(client)
    params = {"AccessKeyId": KEY, "Status": "Inactive", "UserName": "u"}
    stub.add_response("update_access_key", {}, params)
    stub.activate()
    client.update_access_key(**params)
    stub.assert_no_pending_responses()


def test_the_read_only_guard_still_refuses_containment_writes() -> None:
    client = safety.install_aws_guard(_iam())
    stub = Stubber(client)
    stub.add_response("update_access_key", {}, {"AccessKeyId": KEY, "Status": "Inactive"})
    stub.activate()
    with pytest.raises(ReadOnlyViolation):
        client.update_access_key(AccessKeyId=KEY, Status="Inactive")


SP = "00000000-0000-4000-8000-0000000000a1"


@pytest.mark.parametrize(
    "url",
    [
        f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP}",
        f"https://graph.microsoft.com/v1.0/servicePrincipals(appId='{SP}')",
    ],
)
def test_graph_containment_patch_allowed(url: str) -> None:
    safety.check_http_contain("PATCH", url, {"accountEnabled": False})
    safety.check_http_contain("PATCH", url, {"accountEnabled": True})
    with pytest.raises(ReadOnlyViolation):
        check_http("PATCH", url, {"accountEnabled": False})  # the read-only path still refuses


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        (
            "PATCH",
            f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP}",
            {"accountEnabled": False, "displayName": "x"},
        ),
        (
            "PATCH",
            f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP}",
            {"accountEnabled": "false"},
        ),
        ("PATCH", f"https://graph.microsoft.com/v1.0/applications/{SP}", {"accountEnabled": False}),
        (
            "PATCH",
            f"https://graph.microsoft.com/beta/servicePrincipals/{SP}",
            {"accountEnabled": False},
        ),
        ("DELETE", f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP}", None),
        (
            "POST",
            f"https://graph.microsoft.com/v1.0/applications/{SP}/removePassword",
            {"keyId": SP},
        ),
        (
            "PATCH",
            f"http://graph.microsoft.com/v1.0/servicePrincipals/{SP}",
            {"accountEnabled": False},
        ),
    ],
)
def test_graph_containment_refuses(method: str, url: str, body: Any) -> None:
    with pytest.raises(WriteNotAllowed):
        safety.check_http_contain(method, url, body)


def test_only_react_and_safety_touch_the_containment_allowlist() -> None:
    names = {
        "install_aws_contain_guard",
        "check_http_contain",
        "check_aws_contain_op",
        "WRITE_AWS_OPS",
        "botocore_contain_guard",
    }
    src = ROOT / "src" / "reflex_responder"
    for path in src.rglob("*.py"):
        rel = path.relative_to(src).as_posix()
        if rel == "safety.py" or rel.startswith("react/"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        used |= {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
        assert not used & names, f"{rel} uses {used & names}"


def test_permissions_doc_matches_the_containment_role() -> None:
    import json
    import re

    text = (ROOT / "docs" / "permissions.md").read_text(encoding="utf-8")
    section = text.split("## Containment (v0.4)", 1)[1]
    block = re.search(r"```json\n(.*?)```", section, re.S)
    assert block
    doc = json.loads(block.group(1))
    [allow] = [s for s in doc["Statement"] if s["Effect"] == "Allow"]
    assert set(allow["Action"]) == safety.CONTAIN_ROLE_OPS


# -- Targets ----------------------------------------------------------------------------------


def test_targets_come_from_the_alert(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    t, why = resolve(_decision(policy=p))
    assert why is None
    assert (t.where, t.user, t.access_key_id) == (ACCOUNT, "ci-bot", KEY)

    session = _decision(
        principal=f"arn:aws:sts::{ACCOUNT}:assumed-role/ci-deploy/gha-1",
        credential="ASIA" + "000000042EXAMPLE",
        detector="RFX-S-004",
        policy=p,
    )
    t, why = resolve(session)
    assert why is None
    assert (t.where, t.role) == (ACCOUNT, "ci-deploy")

    root = _decision(principal=f"arn:aws:iam::{ACCOUNT}:root", policy=p)
    assert "isn't an IAM user" in str(resolve(root)[1])
    assert "no IAM principal" in str(resolve(_decision(principal=None, policy=p))[1])

    app_ = _decision(principal=SP, credential="key-id", source="entra:signIns", policy=p)
    assert "no Entra tenant" in str(resolve(app_)[1])
    t, why = resolve(app_, TENANT)
    assert why is None
    assert (t.where, t.app_id) == (TENANT, SP)


# -- State and ledger -------------------------------------------------------------------------


def test_state_round_trip_and_ledger_chain(tmp_path: Path) -> None:
    from reflex_responder.ledger import verify

    p = _policy(tmp_path)
    _state, [a] = _queued(tmp_path, p, [_decision(policy=p)])
    again = State(tmp_path / "state")
    assert again.get(a.id) == a
    assert a.due_at == NOW + timedelta(minutes=15)
    result = verify(tmp_path / "state" / "ledger.jsonl")
    assert result.ok
    assert result.count == 1


def test_a_tampered_ledger_stops_everything(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    _queued(tmp_path, p, [_decision(policy=p)])
    ledger = tmp_path / "state" / "ledger.jsonl"
    ledger.write_text(ledger.read_text("utf-8").replace('"queue"', '"apply"'), encoding="utf-8")
    with pytest.raises(ValueError, match="broken"):
        State(tmp_path / "state")


# -- Guards and the queue ---------------------------------------------------------------------


def test_enqueue_only_would_act_and_only_once(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    github = _decision(credential="hash", source="github:audit-log", principal="dana", policy=p)
    assert github.outcome == "would_ask"
    state, added = _queued(tmp_path, p, [_decision(policy=p), github])
    assert [a.action for a in added] == ["aws.deactivate_access_key"]
    assert enqueue([_decision(policy=p)], p, state, now=LATER) == []


def test_nothing_is_due_before_the_ratify_window(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, _ = _queued(tmp_path, p, [_decision(policy=p)])
    fake = FakeAccount()
    early = NOW + timedelta(minutes=14)
    assert (
        apply_due(
            p, state, {"aws.deactivate_access_key": fake}, execute=True, now=early, env=NO_ENV
        )
        == []
    )
    assert fake.calls == []


def test_apply_after_the_window_and_only_once(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, [_a] = _queued(tmp_path, p, [_decision(policy=p)])
    fake = FakeAccount()
    ex = {"aws.deactivate_access_key": fake}
    [(done, what)] = apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV)
    assert what == "applied"
    assert done.status == "applied"
    assert done.before == {"Status": "Active"}
    assert done.after == {"Status": "Inactive"}
    assert apply_due(p, state, ex, execute=True, now=LATER + timedelta(hours=1), env=NO_ENV) == []
    assert fake.calls == ["read", "apply", "read"]


def _held(tmp_path: Path, policy: Policy, queued_with: Policy | None = None, **kw: Any) -> str:
    """Queue under ``queued_with`` (default: ``policy``), then apply under ``policy``: the
    guards run again at the moment of acting, whatever the policy said when it was queued."""
    first = queued_with or policy
    state, _ = _queued(tmp_path, first, [_decision(policy=first)])
    fake = FakeAccount()
    kw.setdefault("execute", True)
    kw.setdefault("env", NO_ENV)
    [(a, what)] = apply_due(policy, state, {"aws.deactivate_access_key": fake}, now=LATER, **kw)
    assert fake.calls == [], "a guard let a call through"
    return f"{a.status}: {what}"


def test_dry_run_without_execute(tmp_path: Path) -> None:
    assert _held(tmp_path, _policy(tmp_path), execute=False).startswith("pending: dry run")


def test_kill_switch_file_and_env(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / STOP_FILE).write_text("stop", encoding="utf-8")
    assert "kill switch" in _held(tmp_path, p)
    (tmp_path / "state" / STOP_FILE).unlink()
    assert "kill switch" in _held(tmp_path / "b", p, env={STOP_ENV: "1"})


def test_a_shadow_policy_never_acts(tmp_path: Path) -> None:
    shadow = _policy(tmp_path, REACT.replace("mode: react", "mode: shadow"), "shadow.yaml")
    assert "pending: the policy's mode is shadow" in _held(tmp_path, shadow)


def test_scope_refuses_for_good(tmp_path: Path) -> None:
    other = _policy(tmp_path, REACT.replace(ACCOUNT, "222222222222", 1), "other.yaml")
    assert _held(tmp_path, other).startswith("refused: aws 111111111111 is outside")


def test_never_list_refuses_for_good(tmp_path: Path) -> None:
    never = _policy(tmp_path, REACT.replace("*break-glass*", "*:user/deploy/*"), "never.yaml")
    held = _held(tmp_path, never, queued_with=_policy(tmp_path))
    assert held == "refused: the credential or principal is on the never-list"


def test_unresolved_target_refuses_for_good(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, _ = _queued(tmp_path, p, [_decision(principal=f"arn:aws:iam::{ACCOUNT}:root", policy=p)])
    fake = FakeAccount()
    [(a, what)] = apply_due(
        p, state, {"aws.deactivate_access_key": fake}, execute=True, now=LATER, env=NO_ENV
    )
    assert a.status == "refused"
    assert "target unresolved" in what
    assert fake.calls == []


def test_caps_hold_and_release(tmp_path: Path) -> None:
    p = _policy(tmp_path)  # 2 per hour, 3 per day
    keys = ["AKIA" + f"{n:012d}" + "TEST" for n in range(5)]
    state, _ = _queued(
        tmp_path,
        p,
        [
            _decision(n, credential=k, principal=f"{USER_ARN}{n}", policy=p)
            for n, k in enumerate(keys)
        ],
    )
    ex = {"aws.deactivate_access_key": FakeAccount()}
    first = apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV)
    assert [a.status for a, _ in first] == ["applied", "applied", "pending", "pending", "pending"]
    assert "cap reached: 2 action(s) in the last hour" in first[2][1]
    second = apply_due(
        p, state, ex, execute=True, now=LATER + timedelta(hours=1, minutes=1), env=NO_ENV
    )
    assert [a.status for a, _ in second] == ["applied", "pending", "pending"]
    assert "cap reached: 3 action(s) in the last day" in second[1][1]


def test_veto_prevents_and_approve_hurries(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    keys = ["AKIA" + f"{n:012d}" + "TEST" for n in range(2)]
    state, [a, b] = _queued(
        tmp_path, p, [_decision(n, credential=k, policy=p) for n, k in enumerate(keys)]
    )
    veto(state, a.id, now=NOW, reason="it's the nightly job")
    approve(state, b.id, now=NOW + timedelta(minutes=1), reason="confirmed with the owner")
    fake = FakeAccount()
    ex = {"aws.deactivate_access_key": fake}
    soon = NOW + timedelta(minutes=2)
    [(done, what)] = apply_due(p, state, ex, execute=True, now=soon, env=NO_ENV)
    assert (done.id, what) == (b.id, "applied")
    assert state.get(a.id).status == "vetoed"
    assert apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV) == []
    with pytest.raises(ValueError, match="only a pending action"):
        veto(state, b.id, now=LATER, reason="too late")


def test_already_contained_is_a_noop(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, [_a] = _queued(tmp_path, p, [_decision(policy=p)])
    fake = FakeAccount()
    fake.keys[KEY] = "Inactive"
    [(done, _)] = apply_due(
        p, state, {"aws.deactivate_access_key": fake}, execute=True, now=LATER, env=NO_ENV
    )
    assert done.status == "noop"
    assert fake.calls == ["read"]


def test_a_failure_is_recorded_and_not_retried(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, [_a] = _queued(tmp_path, p, [_decision(policy=p)])
    fake = FakeAccount(fail=True)
    ex = {"aws.deactivate_access_key": fake}
    [(done, what)] = apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV)
    assert done.status == "failed"
    assert "AccessDenied (fake)" in what
    assert apply_due(p, state, ex, execute=True, now=LATER + timedelta(hours=2), env=NO_ENV) == []


def test_a_change_that_doesnt_show_fails_verification(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, _ = _queued(tmp_path, p, [_decision(policy=p)])
    [(done, what)] = apply_due(
        p,
        state,
        {"aws.deactivate_access_key": FakeAccount(sticky=True)},
        execute=True,
        now=LATER,
        env=NO_ENV,
    )
    assert done.status == "failed"
    assert "didn't show" in what


def test_undo_restores_and_checks(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    state, [a] = _queued(tmp_path, p, [_decision(policy=p)])
    fake = FakeAccount()
    ex = {"aws.deactivate_access_key": fake}
    apply_due(p, state, ex, execute=True, now=LATER, env=NO_ENV)
    assert undo(state, a.id, ex, execute=False, now=LATER) == "dry run: pass --execute to undo it"
    assert fake.keys[KEY] == "Inactive"
    assert undo(state, a.id, ex, execute=True, now=LATER) == "undone"
    assert fake.keys[KEY] == "Active"
    assert state.get(a.id).status == "undone"
    with pytest.raises(ValueError, match="only an applied action"):
        undo(state, a.id, ex, execute=True, now=LATER)


def test_github_and_entra_tier_two_are_never_queued(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    tier2 = _decision(credential="hash", source="github:audit-log", principal="dana", policy=p)
    _, added = _queued(tmp_path, p, [tier2])
    assert added == []


# -- CLI --------------------------------------------------------------------------------------


def _cli_policy(tmp_path: Path) -> Path:
    path = tmp_path / "react.yaml"
    path.write_text(REACT, encoding="utf-8")
    return path


def test_cli_react_refuses_a_shadow_policy(tmp_path: Path) -> None:
    shadow = tmp_path / "shadow.yaml"
    shadow.write_text(REACT.replace("mode: react", "mode: shadow"), encoding="utf-8")
    result = CliRunner().invoke(
        app, ["react", str(SENSE / "honey-aws.cloudtrail.json"), "--policy", str(shadow)]
    )
    assert result.exit_code == EXIT_ERROR
    assert "shadow mode" in result.output


def test_cli_react_queues_and_carries_out_nothing(tmp_path: Path) -> None:
    runner = CliRunner()
    state = tmp_path / "state"
    policy = _cli_policy(tmp_path)
    logs = [str(p) for p in sorted(SENSE.glob("*.json"))]
    opts = [
        "--honey",
        str(SENSE / "inputs" / "honey.yaml"),
        "--leaks",
        str(SENSE / "inputs" / "leaks.gitleaks.json"),
    ]
    base = ["--policy", str(policy), "--state", str(state)]
    result = runner.invoke(app, ["react", *logs, *base, "--out", str(tmp_path / "out"), *opts])
    assert result.exit_code == 0, result.output
    assert "Queued 3 new action(s)" in result.output
    assert "Nothing was carried out." in result.output
    listed = runner.invoke(app, ["actions", "--state", str(state)])
    assert listed.output.count("[pending]") == 3

    stop = runner.invoke(app, ["actions", "--stop", "--state", str(state)])
    assert stop.exit_code == 0
    assert "Kill switch: the kill switch is on" in stop.output
    resumed = runner.invoke(app, ["actions", "--resume", "--ledger", "--state", str(state)])
    assert not (state / STOP_FILE).exists()
    assert "Ledger: 3 entries, chain intact." in resumed.output

    ident = listed.output.split()[0]
    vetoed = runner.invoke(app, ["veto", ident, "--reason", "test", "--state", str(state)])
    assert vetoed.exit_code == 0
    assert f"Vetoed {ident}." in vetoed.output
    again = runner.invoke(app, ["veto", ident, "--reason", "x", "--state", str(state)])
    assert again.exit_code == EXIT_ERROR
    assert "only a pending action can be vetoed" in again.output
    missing = runner.invoke(
        app, ["approve", "RFX-X-0000000000", "--reason", "x", "--state", str(state)]
    )
    assert missing.exit_code == EXIT_ERROR
    assert "no action RFX-X-0000000000" in missing.output
    nothing = runner.invoke(app, ["react", *base])
    assert nothing.exit_code == 2


def test_cli_apply_due_is_a_dry_run_without_execute(tmp_path: Path) -> None:
    p = _policy(tmp_path)
    _, [a] = _queued(tmp_path, p, [_decision(policy=p)])
    runner = CliRunner()
    state = ["--state", str(tmp_path / "state")]
    approved = runner.invoke(app, ["approve", a.id, "--reason", "now", *state])
    assert approved.exit_code == 0
    dry = runner.invoke(
        app, ["react", "--apply-due", "--policy", str(tmp_path / "react.yaml"), *state]
    )
    assert dry.exit_code == 0
    assert "[pending] dry run" in dry.output
    stopped = runner.invoke(
        app,
        ["react", "--apply-due", "--execute", "--policy", str(tmp_path / "react.yaml"), *state],
        env={STOP_ENV: "1"},
    )
    assert stopped.exit_code == EXIT_ACTION
    assert "kill switch is on (REFLEX_STOP=1)" in stopped.output


def test_policy_check_says_what_a_react_policy_can_do(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["policy", "check", str(_cli_policy(tmp_path))])
    assert result.exit_code == 0, result.output
    assert f"aws-keys: aws.deactivate_access_key in aws {ACCOUNT}" in result.output
    assert f"entra-decoy: entra.disable_service_principal in entra {TENANT}" in result.output
    assert "github: github.revoke_token is Tier 2, so a human is asked instead" in result.output
