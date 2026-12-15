"""The v0.4 release gate (BUILD_PLAN 19.7): every v0.2 attack fixture, end to end through Sense,
the example react policy, the queue and the executors, against a fake account and a fake
tenant. Nothing is sent anywhere."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder import cli
from reflex_responder.react.executors import available
from reflex_responder.react.queue import apply_due, approve, enqueue, undo
from reflex_responder.react.state import PendingAction, State
from reflex_responder.safety import CONTAIN_ROLE_OPS
from reflex_responder.shadow.engine import Decision, decide
from reflex_responder.shadow.policy import Policy, default_path, load
from tests import entra_burst, github_burst, sense_logs
from tests.react_fakes import FakeAccount, FakeTenant
from tests.test_sense_gate import BENIGN, SCENARIOS, SENSE, Scenario, _github_leak_report

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "src" / "reflex_responder" / "react" / "example.yaml"
RESULTS = ROOT / "docs" / "results-v0.4.md"
TODAY = datetime(2026, 12, 12).date()
ACCOUNT = "111111111111"
NO_ENV: dict[str, str] = {}

# What each attack must end in: (action, outcome).
EXPECTED: dict[str, set[tuple[str, str]]] = {
    "aws-burst": {("aws.deactivate_access_key", "applied")},
    "honey": {("aws.deactivate_access_key", "applied")},
    "github-leak": {("github.revoke_token", "would_ask")},
    "session-theft": {("aws.revoke_role_sessions", "applied")},
    "llmjacking": {("aws.deactivate_access_key", "applied")},
    # RFX-S-006 is medium and has benign look-alikes (docs/results-v0.3.md), so it only asks.
    "entra-secret": {("entra.remove_client_secret", "would_ask")},
    # The same sign-ins from a decoy app: any use at all, so the app is switched off.
    # The decoy app signs in with two secrets: two alerts. The second finds the app already
    # switched off, so it is a no-op.
    "entra-decoy": {
        ("entra.disable_service_principal", "applied"),
        ("entra.disable_service_principal", "noop"),
        ("entra.remove_client_secret", "would_ask"),
    },
}
ENTRA_DECOY = Scenario(
    "entra-decoy",
    [sense_logs.ENTRA_FILE],
    entra_burst.KEY_ID,
    ["RFX-S-001", "RFX-S-006"],
    lambda r: min(e.time for e in r.window if e.principal == entra_burst.APP_ID),
)
GATE = [*SCENARIOS, ENTRA_DECOY]


@dataclass
class Run:
    decisions: list[Decision]
    actions: list[PendingAction]
    account: FakeAccount
    tenant: FakeTenant
    state: State
    before: tuple[Any, Any]
    out: Path
    ttc: dict[str, timedelta] = field(default_factory=dict)


def _example() -> Policy:
    return load(EXAMPLE, today=TODAY)


def _inputs(s: Scenario, tmp_path: Path) -> tuple[Path | None, list[Path]]:
    honey: Path | None = None
    leaks: list[Path] = []
    if s.honey:
        honey = SENSE / sense_logs.HONEY_LIST
    if s.name == "entra-decoy":
        honey = tmp_path / "honey.yaml"
        honey.write_text(f'entra_app_ids: ["{entra_burst.APP_ID}"]\n', encoding="utf-8")
    if s.aws_leaks:
        leaks.append(SENSE / sense_logs.LEAKS)
    if s.github_leaks:
        leaks.append(_github_leak_report(tmp_path))
    return honey, leaks


def _fixed(when: datetime) -> Callable[[], datetime]:
    return lambda: when


def contain(s: Scenario, tmp_path: Path, *, approve_at_once: bool = False) -> Run:
    """Sense, decide and queue as a live deployment would at each decision's log time, then
    apply when due (or at once, approved) against the fakes."""
    rules = _example()
    honey, leaks = _inputs(s, tmp_path)
    out = tmp_path / "out"
    result, raised, quiet = cli._sense_core(
        [SENSE / name for name in s.logs],
        out=out,
        window="24h",
        since=None,
        baseline=None,
        honey=honey,
        leaks=leaks or None,
        rules=rules,
        policy_name=EXAMPLE.name,
    )
    decisions = decide(raised, rules, result.baseline, suppressed=quiet)
    attack_starts = s.detect_by(result)  # the first attacker event (test_sense_gate.py)
    keys = {
        d.credential: str(d.principal).rsplit("/", 1)[-1]
        for d in decisions
        if d.action in ("aws.deactivate_access_key", "aws.deny_all_inline")
    }
    account = FakeAccount(ACCOUNT, keys)
    tenant = FakeTenant(entra_burst.TENANT, [entra_burst.APP_ID])
    before = (account.snapshot(), tenant.snapshot())
    state = State(tmp_path / "state")
    run = Run(decisions, [], account, tenant, state, before, out)
    for d in decisions:
        if d.outcome != "would_act":
            continue
        [a] = enqueue([d], rules, state, now=d.fires_at, entra_tenant=entra_burst.TENANT)
        when = d.fires_at
        if approve_at_once:
            approve(state, a.id, now=when, reason="gate: approved at once")
        else:
            when = a.due_at
        ex = available(state, iam=account, graph=tenant, clock=_fixed(when))
        [(done, what)] = apply_due(rules, state, ex, execute=True, now=when, env=NO_ENV)
        assert done.id == a.id
        run.actions.append(done)
        if done.status == "noop":
            continue
        assert what == "applied", f"{s.name}: {what}"
        assert done.applied_at is not None
        run.ttc[d.action] = done.applied_at - attack_starts
    state.save()
    return run


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Run]:
    return {s.name: contain(s, tmp_path_factory.mktemp(s.name)) for s in GATE}


# -- Contain ----------------------------------------------------------------------------------


@pytest.mark.parametrize("s", GATE, ids=lambda s: s.name)
def test_gate_contain(s: Scenario, runs: dict[str, Run]) -> None:
    r = runs[s.name]
    ended: set[tuple[str, str]] = {
        (d.action, d.outcome) for d in r.decisions if d.outcome == "would_ask"
    }
    ended |= {(a.action, str(a.status)) for a in r.actions}
    assert ended == EXPECTED[s.name]
    for a in r.actions:
        assert a.credential == s.credential or a.action == "entra.disable_service_principal"


def test_gate_contain_changes_the_fake_account(runs: dict[str, Run]) -> None:
    assert runs["honey"].account.snapshot()["keys"] == {sense_logs.DECOY_KEY: "Inactive"}
    roles = runs["session-theft"].account.snapshot()["role_policies"]
    assert list(roles) == [("ci-deploy", "AWSRevokeOlderSessions")]
    assert runs["entra-decoy"].tenant.snapshot() == {entra_burst.APP_ID: False}


def test_gate_would_ask_prints_the_command_for_a_human(tmp_path: Path) -> None:
    rules = tmp_path / "react.yaml"
    rules.write_text(EXAMPLE.read_text("utf-8"), encoding="utf-8")
    base = ["react", "--policy", str(rules), "--state", str(tmp_path / "state")]
    leaks = ["--leaks", str(_github_leak_report(tmp_path))]
    gh = CliRunner().invoke(
        cli.app, [*base, str(SENSE / sense_logs.GITHUB_FILE), *leaks, "--out", str(tmp_path / "a")]
    )
    assert gh.exit_code == 0, gh.output
    assert "Needs a human: github.revoke_token" in gh.output
    assert "curl -X POST https://api.github.com/credentials/revoke" in gh.output
    assert '"<the leaked token>"' in gh.output
    assert github_burst.TOKEN not in gh.output
    entra = CliRunner().invoke(
        cli.app,
        [*base, str(SENSE / sense_logs.ENTRA_FILE), "--entra-tenant", entra_burst.TENANT,
         "--out", str(tmp_path / "b")],
    )  # fmt: skip
    assert entra.exit_code == 0, entra.output
    command = f"az ad app credential delete --id {entra_burst.APP_ID} --key-id {entra_burst.KEY_ID}"
    assert command in entra.output


# -- Time to contain --------------------------------------------------------------------------

TTC_ROW = re.compile(r"^\| ([a-z-]+) \| `([a-z_.]+)` \| (\d+) s \| (\d+) s \|", re.M)


def test_gate_time_to_contain_is_reported(runs: dict[str, Run], tmp_path: Path) -> None:
    measured = {}
    for s in GATE:
        (tmp_path / s.name).mkdir()
        approved = contain(s, tmp_path / s.name, approve_at_once=True)
        for action, ttc in runs[s.name].ttc.items():
            measured[(s.name, action)] = (int(ttc.total_seconds()),
                                          int(approved.ttc[action].total_seconds()))  # fmt: skip
            assert ttc - approved.ttc[action] == _example().ratify_window
    documented = {(n, a): (int(w), int(o)) for n, a, w, o in TTC_ROW.findall(RESULTS.read_text())}
    assert documented == measured


# -- No harm on benign data -------------------------------------------------------------------


def test_gate_benign_fixtures_apply_nothing(tmp_path: Path) -> None:
    rules = _example()
    result, raised, quiet = cli._sense_core(
        BENIGN, out=tmp_path / "out", window="24h", since=None, baseline=None, honey=None,
        leaks=None, rules=rules, policy_name=EXAMPLE.name,
    )  # fmt: skip
    decisions = decide(raised, rules, result.baseline, suppressed=quiet)
    state = State(tmp_path / "state")
    assert enqueue(decisions, rules, state, now=datetime(2026, 12, 12)) == []


def test_gate_example_policy_has_the_default_packs_rules() -> None:
    """The held-out corpus result (0 wrong containments on seeds 111 to 120, asserted in
    test_shadow_gate.py) is for the default pack. The example react policy only adds mode, scope
    and the never-list, so the same decisions follow."""
    example, default = _example(), load(default_path(), today=TODAY)
    for key in ("policies", "networks", "suppress", "caps", "ratify_window", "follow_children"):
        assert getattr(example, key) == getattr(default, key), key
    assert example.never.credentials == default.never.credentials == []


# -- Undo -------------------------------------------------------------------------------------


@pytest.mark.parametrize("s", GATE, ids=lambda s: s.name)
def test_gate_undo_restores_the_state_before(s: Scenario, tmp_path: Path) -> None:
    r = contain(s, tmp_path)
    for a in r.actions:
        if a.applied_at is None:
            continue  # a no-op changed nothing, so there is nothing to undo
        later: datetime = a.applied_at + timedelta(hours=1)
        ex = available(r.state, iam=r.account, graph=r.tenant, clock=_fixed(later))
        assert undo(r.state, a.id, ex, execute=True, now=later) == "undone"
    assert (r.account.snapshot(), r.tenant.snapshot()) == r.before


# -- Guards -----------------------------------------------------------------------------------


def test_gate_every_guard_is_proven() -> None:
    from tests import test_react_rails as rails

    for name in (
        "test_scope_refuses_for_good",
        "test_never_list_refuses_for_good",
        "test_caps_hold_and_release",
        "test_kill_switch_file_and_env",
        "test_veto_prevents_and_approve_hurries",
        "test_dry_run_without_execute",
        "test_a_shadow_policy_never_acts",
    ):
        assert callable(getattr(rails, name)), name


# -- Writes only on the list ------------------------------------------------------------------


def test_gate_every_call_was_on_the_allowlist(runs: dict[str, Run]) -> None:
    calls = {c for r in runs.values() for c in r.account.calls}
    assert calls
    assert calls <= CONTAIN_ROLE_OPS
    graph = {c for r in runs.values() for c in r.tenant.calls}
    assert graph == {"GET servicePrincipals", "PATCH servicePrincipals"}


# -- Secret hygiene ---------------------------------------------------------------------------


def test_gate_no_secret_in_queue_ledger_or_reports(runs: dict[str, Run]) -> None:
    rows = json.loads((SENSE / sense_logs.LEAKS).read_text("utf-8"))
    secrets = [str(r["Secret"]) for r in rows if len(str(r.get("Secret", ""))) > 20]
    secrets.append(github_burst.TOKEN)
    for r in runs.values():
        for folder in (r.state.folder, r.out):
            for path in folder.rglob("*"):
                if path.is_file():
                    text = path.read_text("utf-8")
                    for secret in secrets:
                        assert secret not in text, f"a secret in {path.name}"
