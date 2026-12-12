"""v0.4 R2: the AWS Tier 1 actions, round-tripped on stubbed IAM with exactly the documented
parameters (BUILD_PLAN 19.5). botocore's Stubber answers every call: nothing is sent."""

from __future__ import annotations

import json
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber

from reflex_responder.ledger import verify
from reflex_responder.react.aws import DENY_ALL, DENY_ALL_NAME, REVOKE_NAME, revoke_document
from reflex_responder.react.executors import available
from reflex_responder.react.queue import apply_due, undo
from reflex_responder.react.state import State
from reflex_responder.safety import install_aws_contain_guard
from tests.test_react_rails import (
    ACCOUNT,
    FAKE_SECRET,
    KEY,
    LATER,
    NO_ENV,
    _decision,
    _policy,
    _queued,
)

ROLE_SESSION = f"arn:aws:sts::{ACCOUNT}:assumed-role/ci-deploy/gha-1"
SESSION_KEY = "ASIA" + "000000042EXAMPLE"  # fake, labelled
DENY_POLICY = """
  - name: aws-deny
    when: {detectors: [RFX-S-002], provider: aws}
    do: aws.deny_all_inline
"""


class StubIam:
    """One stubbed IAM client with the containment guard, for the one scoped account."""

    def __init__(self) -> None:
        client = boto3.client(
            "iam",
            region_name="us-east-1",
            aws_access_key_id="AKIA" + "FAKEFAKEFAKEFAKE",  # fake, labelled
            aws_secret_access_key=FAKE_SECRET,
        )
        self.client = install_aws_contain_guard(client)
        self.stub = Stubber(self.client)
        self.stub.activate()

    def iam(self, account: str) -> Any:
        assert account == ACCOUNT
        return self.client

    # -- responses ------------------------------------------------------------------------------

    def keys(self, status: str) -> None:
        self.stub.add_response(
            "list_access_keys",
            {"AccessKeyMetadata": [{"UserName": "ci-bot", "AccessKeyId": KEY, "Status": status}]},
            {"UserName": "ci-bot"},
        )

    def update(self, status: str, error: str | None = None) -> None:
        params = {"UserName": "ci-bot", "AccessKeyId": KEY, "Status": status}
        if error:
            self.stub.add_client_error(
                "update_access_key", error, "fake error", 403, expected_params=params
            )
        else:
            self.stub.add_response("update_access_key", {}, params)

    def get_policy(self, op: str, name_key: str, name: str, doc: dict[str, Any] | None) -> None:
        params = {
            name_key: name,
            "PolicyName": DENY_ALL_NAME if op == "get_user_policy" else REVOKE_NAME,
        }
        if doc is None:
            self.stub.add_client_error(op, "NoSuchEntity", "not found", 404, expected_params=params)
        else:
            body = {**params, "PolicyDocument": urllib.parse.quote(json.dumps(doc))}
            self.stub.add_response(op, body, params)

    def write(self, op: str, params: dict[str, Any], error: str | None = None) -> None:
        if error:
            self.stub.add_client_error(op, error, "fake error", 409, expected_params=params)
        else:
            self.stub.add_response(op, {}, params)


NOW_CLOCK = LATER


def _run(tmp_path: Path, policy_text: str | None = None, **decision: Any) -> tuple[State, Any]:
    p = _policy(tmp_path) if policy_text is None else _policy(tmp_path, policy_text, "p.yaml")
    state, _ = _queued(tmp_path, p, [_decision(policy=p, **decision)])
    return state, p


def _apply(state: State, policy: Any, iam: StubIam) -> list[tuple[Any, str]]:
    ex = available(state, iam=iam, clock=lambda: NOW_CLOCK)
    return apply_due(policy, state, ex, execute=True, now=NOW_CLOCK, env=NO_ENV)


def _undo(state: State, ident: str, iam: StubIam) -> str:
    ex = available(state, iam=iam, clock=lambda: NOW_CLOCK)
    return undo(state, ident, ex, execute=True, now=NOW_CLOCK)


def _ledger_ops(state: State) -> list[str]:
    lines = (state.folder / "ledger.jsonl").read_text("utf-8").splitlines()
    return [json.loads(line)["op"] for line in lines]


# -- aws.deactivate_access_key ----------------------------------------------------------------


def test_deactivate_key_round_trip(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.keys("Active")
    iam.update("Inactive")
    iam.keys("Inactive")
    [(a, what)] = _apply(state, p, iam)
    assert (a.status, what) == ("applied", "applied")
    assert (a.before, a.after) == ({"Status": "Active"}, {"Status": "Inactive"})

    iam.update("Active")
    iam.keys("Active")
    assert _undo(state, a.id, iam) == "undone"
    iam.stub.assert_no_pending_responses()
    assert _ledger_ops(state) == [
        "queue",
        "ListAccessKeys", "UpdateAccessKey", "ListAccessKeys", "apply",
        "UpdateAccessKey", "ListAccessKeys", "undo",
    ]  # fmt: skip
    assert verify(state.folder / "ledger.jsonl").ok


def test_deactivate_key_already_inactive_is_a_noop(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.keys("Inactive")
    [(a, _)] = _apply(state, p, iam)
    assert a.status == "noop"
    iam.stub.assert_no_pending_responses()


def test_deactivate_key_failure_is_recorded_and_not_retried(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.keys("Active")
    iam.update("Inactive", error="AccessDenied")
    [(a, what)] = _apply(state, p, iam)
    assert a.status == "failed"
    assert "iam:UpdateAccessKey failed: AccessDenied" in what
    assert _apply(state, p, iam) == []
    iam.stub.assert_no_pending_responses()


def test_a_key_the_user_doesnt_have_fails_before_any_write(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.stub.add_response("list_access_keys", {"AccessKeyMetadata": []}, {"UserName": "ci-bot"})
    [(a, what)] = _apply(state, p, iam)
    assert a.status == "failed"
    assert f"has no key {KEY}" in what
    iam.stub.assert_no_pending_responses()


# -- aws.deny_all_inline ----------------------------------------------------------------------


def _deny_policy() -> str:
    from tests.test_react_rails import REACT

    head, _ = REACT.split("policies:\n", 1)
    return head + "policies:" + DENY_POLICY


def test_deny_all_round_trip(tmp_path: Path) -> None:
    state, p = _run(tmp_path, _deny_policy(), detector="RFX-S-002")
    iam = StubIam()
    user = {"UserName": "ci-bot", "PolicyName": DENY_ALL_NAME}
    iam.get_policy("get_user_policy", "UserName", "ci-bot", None)
    iam.write("put_user_policy", {**user, "PolicyDocument": json.dumps(DENY_ALL)})
    iam.get_policy("get_user_policy", "UserName", "ci-bot", DENY_ALL)
    [(a, what)] = _apply(state, p, iam)
    assert what == "applied"
    assert a.before == {DENY_ALL_NAME: None}
    assert a.after == {DENY_ALL_NAME: DENY_ALL}

    iam.write("delete_user_policy", user)
    iam.get_policy("get_user_policy", "UserName", "ci-bot", None)
    assert _undo(state, a.id, iam) == "undone"
    iam.stub.assert_no_pending_responses()


def test_deny_all_already_there_is_a_noop(tmp_path: Path) -> None:
    state, p = _run(tmp_path, _deny_policy(), detector="RFX-S-002")
    iam = StubIam()
    iam.get_policy("get_user_policy", "UserName", "ci-bot", DENY_ALL)
    [(a, _)] = _apply(state, p, iam)
    assert a.status == "noop"
    iam.stub.assert_no_pending_responses()


# -- aws.revoke_role_sessions -----------------------------------------------------------------


def _session(tmp_path: Path) -> tuple[State, Any]:
    return _run(tmp_path, principal=ROLE_SESSION, credential=SESSION_KEY, detector="RFX-S-004")


def test_revoke_sessions_round_trip(tmp_path: Path) -> None:
    state, p = _session(tmp_path)
    iam = StubIam()
    role = {"RoleName": "ci-deploy", "PolicyName": REVOKE_NAME}
    written = revoke_document(NOW_CLOCK + timedelta(seconds=30))
    assert written["Statement"][0]["Condition"] == {
        "DateLessThan": {"aws:TokenIssueTime": "2026-12-12T12:16:30Z"}
    }
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", None)
    iam.write("put_role_policy", {**role, "PolicyDocument": json.dumps(written)})
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", written)
    [(a, what)] = _apply(state, p, iam)
    assert what == "applied"

    iam.write("delete_role_policy", role)
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", None)
    assert _undo(state, a.id, iam) == "undone"
    iam.stub.assert_no_pending_responses()


def test_revoke_sessions_already_covering_the_alert_is_a_noop(tmp_path: Path) -> None:
    state, p = _session(tmp_path)
    iam = StubIam()
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", revoke_document(NOW_CLOCK))
    [(a, _)] = _apply(state, p, iam)
    assert a.status == "noop"
    iam.stub.assert_no_pending_responses()


def test_an_older_revoke_is_replaced_and_restored_on_undo(tmp_path: Path) -> None:
    state, p = _session(tmp_path)
    iam = StubIam()
    role = {"RoleName": "ci-deploy", "PolicyName": REVOKE_NAME}
    old = revoke_document(datetime(2026, 1, 1, tzinfo=UTC))
    new = revoke_document(NOW_CLOCK + timedelta(seconds=30))
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", old)
    iam.write("put_role_policy", {**role, "PolicyDocument": json.dumps(new)})
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", new)
    [(a, _)] = _apply(state, p, iam)
    assert a.status == "applied"

    iam.write("put_role_policy", {**role, "PolicyDocument": json.dumps(old)})
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", old)
    assert _undo(state, a.id, iam) == "undone"
    iam.stub.assert_no_pending_responses()


def test_a_service_linked_role_fails_cleanly(tmp_path: Path) -> None:
    state, p = _session(tmp_path)
    iam = StubIam()
    role = {"RoleName": "ci-deploy", "PolicyName": REVOKE_NAME}
    iam.get_policy("get_role_policy", "RoleName", "ci-deploy", None)
    doc = json.dumps(revoke_document(NOW_CLOCK + timedelta(seconds=30)))
    iam.write("put_role_policy", {**role, "PolicyDocument": doc}, error="UnmodifiableEntity")
    [(a, what)] = _apply(state, p, iam)
    assert a.status == "failed"
    assert "UnmodifiableEntity" in what


def test_an_undo_that_doesnt_take_is_reported(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.keys("Active")
    iam.update("Inactive")
    iam.keys("Inactive")
    [(a, _)] = _apply(state, p, iam)
    iam.update("Active")
    iam.keys("Inactive")  # the change didn't take
    assert _undo(state, a.id, iam).startswith("undo failed: the state read back differs")
    assert state.get(a.id).status == "applied"


def test_nothing_secret_reaches_the_ledger(tmp_path: Path) -> None:
    state, p = _run(tmp_path)
    iam = StubIam()
    iam.keys("Active")
    iam.update("Inactive")
    iam.keys("Inactive")
    _apply(state, p, iam)
    text = (state.folder / "ledger.jsonl").read_text("utf-8")
    assert FAKE_SECRET not in text


@pytest.mark.parametrize("op", ["DeleteUser", "CreateAccessKey"])
def test_executors_cannot_reach_other_operations(op: str) -> None:
    from botocore import xform_name

    from reflex_responder.safety import WriteNotAllowed

    iam = StubIam()
    # Queue a response, so the Stubber would answer: only the guard can stop the call.
    response = (
        {
            "AccessKey": {
                "UserName": "ci-bot",
                "AccessKeyId": KEY,
                "Status": "Active",
                "SecretAccessKey": FAKE_SECRET,
            }
        }
        if op == "CreateAccessKey"
        else {}
    )
    iam.stub.add_response(xform_name(op), response, {"UserName": "ci-bot"})
    with pytest.raises(WriteNotAllowed):
        getattr(iam.client, xform_name(op))(UserName="ci-bot")


def test_every_verified_action_has_an_executor_and_no_other(tmp_path: Path) -> None:
    from reflex_responder.catalogs import containment_actions

    ex = available(State(tmp_path / "state"), iam=StubIam())
    verified = {a.id for a in containment_actions().values() if a.verified}
    assert verified == set(ex)
    assert all(containment_actions()[name].tier == 1 for name in ex)
