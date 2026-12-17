"""Outbreak mode (BUILD_PLAN 25.4, milestone E4): one test or more per safety rule. Nothing here
touches an account: the executor is an in-memory fake, and every credential is fake."""

from __future__ import annotations

import ast
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.ledger import Ledger, digest, verify
from reflex_responder.outbreak import mode
from reflex_responder.outbreak import plan as op
from reflex_responder.outbreak import scope as sc
from reflex_responder.react import outbreak as rob
from reflex_responder.react.queue import apply_due
from reflex_responder.react.state import STOP_FILE, PendingAction, State, Target
from reflex_responder.shadow.policy import Policy, load

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "outbreak" / "example"
NOW = datetime(2026, 3, 16, 9, 0, tzinfo=UTC)
ACCOUNT = "111111111111"
KEY = "AKIA000000051EXAMPLE"  # fake: the fixture's api deploy key
runner = CliRunner()

POLICY = f"""version: 1
mode: react
scope:
  aws_accounts: ["{ACCOUNT}"]
caps: {{per_hour: 1, per_day: 2, outbreak: {{outbreak}}}}
ratify_window: 10m
never:
  principals: ["arn:aws:iam::*:role/Reflex*", "*break-glass*"]
  credentials: []
policies:
  - name: aws-keys
    when: {{detectors: [RFX-S-002], provider: aws}}
    do: aws.deactivate_access_key
"""


def _policy(tmp_path: Path, outbreak: int = 5, text: str = POLICY) -> Policy:
    path = tmp_path / "react.yaml"
    path.write_text(text.replace("{outbreak}", str(outbreak)), encoding="utf-8")
    return load(path, today=date(2026, 3, 16))


class Keys:
    """An in-memory stand-in for IAM access keys: Active or Inactive."""

    def __init__(self) -> None:
        self.status: dict[str, str] = {}

    def read(self, a: PendingAction) -> dict[str, Any]:
        return {"Status": self.status.get(a.target.access_key_id or "", "Active")}

    def apply(self, a: PendingAction) -> None:
        self.status[a.target.access_key_id or ""] = "Inactive"

    def undo(self, a: PendingAction) -> None:
        self.status[a.target.access_key_id or ""] = "Active"

    def contained(self, a: PendingAction, state: dict[str, Any]) -> bool:
        return bool(state["Status"] == "Inactive")


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    out = tmp_path / "outbreak"
    data = sc.scope(
        sc.read_ioc(FIX / "ioc.yaml"),
        workflows=FIX / "workflows",
        runs=sc.load_runs([FIX / "runs.json"]),
        inventory=sc.read_inventory(FIX / "inventory.yaml"),
        trusts=sc.read_trusts(FIX / "trusts.json"),
        lockfiles=FIX / "lockfiles",
    )
    sc.write(data, out)
    op.write(
        op.make(
            op.read_exposure(out),
            inventory=sc.read_inventory(FIX / "inventory.yaml"),
            reach=op.read_reach(FIX / "reach.yaml"),
        ),
        out,
    )
    return out


def _declare(
    folder: Path, state: Path, hours: int = 12, ledger: Ledger | None = None
) -> mode.Declaration:
    return mode.declare(
        folder,
        state,
        span=timedelta(hours=hours),
        reason="changed-files compromise",
        now=NOW,
        ledger=ledger,
    )


def _listed(state: Path, *extra: mode.Listed) -> mode.Declaration:
    """Add fake Confirmed AWS keys to the declaration, as if scope had found them."""
    d = mode.load(state)
    assert d
    d.credentials += list(extra)
    (state / mode.DECLARATION).write_text(d.model_dump_json(), encoding="utf-8")
    return d


def _key(n: int, wave: int, user: str = "svc") -> mode.Listed:
    return mode.Listed(
        credential=f"AKIA0000000{n:02d}0EXAMPLE",
        kind="aws_access_key",
        grade="confirmed",
        wave=wave,
        principal=f"arn:aws:iam::{ACCOUNT}:user/{user}{n}",
    )


def _run(
    policy: Policy, st: State, keys: Keys, at: datetime, *, execute: bool = True
) -> list[tuple[str, str]]:
    out = apply_due(policy, st, {"aws.deactivate_access_key": keys}, execute=execute, now=at)
    return [(a.credential, what) for a, what in out]


LATER = NOW + timedelta(minutes=11)  # past the ratify window


# -- Declared by a person, with a reason, for at most 48 hours -----------------------------------


def test_the_fixture_declares_and_queues_its_one_containable_key(
    folder: Path, tmp_path: Path
) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    assert d.listed(KEY)
    added, human = rob.enqueue(d, _policy(tmp_path), st, now=NOW)
    assert [(a.credential, a.action, a.wave) for a in added] == [
        (KEY, "aws.deactivate_access_key", 1)
    ]
    assert added[0].target == Target(
        provider="aws", where=ACCOUNT, user="api-deploy", access_key_id=KEY
    )
    # The npm token and the pages token are Confirmed, but no Tier 1 action contains them.
    assert {c.credential for c in human} == {"sha256:00000000000000a1", "sha256:00000000000000d5"}
    assert rob.enqueue(d, _policy(tmp_path), st, now=NOW) == ([], human)  # queued once


@pytest.mark.parametrize("span", ["49h", "0h", "3000m", "2d", "12", ""])
def test_more_than_48_hours_or_nonsense_is_refused(span: str) -> None:
    with pytest.raises(ValueError, match=r"48h|90m"):
        mode.parse_span(span)
    assert mode.parse_span("48h") == timedelta(hours=48)


@pytest.mark.parametrize(
    "reason",
    ["", "   ", "key is AKIA" + "Z7Q2M4K8R1T5W9Y3 secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEFAKEFA"],
)
def test_a_reason_is_required_and_never_a_secret(folder: Path, tmp_path: Path, reason: str) -> None:
    with pytest.raises(ValueError, match=r"reason|secret") as e:
        mode.declare(folder, tmp_path / "s", span=timedelta(hours=1), reason=reason, now=NOW)
    assert "wJalr" not in str(e.value)
    assert not (tmp_path / "s" / mode.DECLARATION).exists()


def test_one_declaration_at_a_time(folder: Path, tmp_path: Path) -> None:
    _declare(folder, tmp_path / "s")
    with pytest.raises(ValueError, match="already declared"):
        _declare(folder, tmp_path / "s")


def test_only_the_command_line_declares() -> None:
    """Nothing reads an alert, a log or the console and declares: only cli.py calls declare."""
    src = ROOT / "src" / "reflex_responder"
    callers = set()
    for path in src.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if (
                isinstance(node, ast.Attribute)
                and node.attr in ("declare", "end")
                and isinstance(node.value, ast.Name)
                and node.value.id == "mode"
            ):
                callers.add(path.relative_to(src).as_posix())
    assert callers == {"cli.py"}


def test_it_stops_when_it_expires(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, hours=1, ledger=st.ledger)
    rob.enqueue(d, _policy(tmp_path), st, now=NOW)
    out = _run(_policy(tmp_path), st, Keys(), NOW + timedelta(hours=1))
    assert out == [(KEY, "outbreak mode isn't declared, or has ended or expired")]
    assert st.actions[next(iter(st.actions))].status == "refused"
    assert rob.enqueue(d, _policy(tmp_path), st, now=NOW + timedelta(hours=2)) == ([], [])


def test_end_stops_it_at_once(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    rob.enqueue(d, _policy(tmp_path), st, now=NOW)
    mode.end(
        st.folder, reason="contained by hand", now=NOW + timedelta(minutes=1), ledger=st.ledger
    )
    assert mode.active(st.folder, NOW + timedelta(minutes=2)) is None
    keys = Keys()
    assert _run(_policy(tmp_path), st, keys, LATER)[0][1].startswith("outbreak mode isn't")
    assert keys.status == {}
    with pytest.raises(ValueError, match="No outbreak mode"):
        mode.end(st.folder, reason="again", now=LATER, ledger=st.ledger)
    ops = [json.loads(x)["op"] for x in (st.folder / mode.LEDGER).read_text("utf-8").splitlines()]
    assert ops == ["outbreak_declare", "queue", "outbreak_end", "refuse"]
    assert verify(st.folder / mode.LEDGER).ok


# -- Its budget is only for credentials on the list ----------------------------------------------


def test_it_acts_on_the_list_under_its_own_cap(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    _declare(folder, st.folder, ledger=st.ledger)
    d = _listed(st.folder, _key(1, 1), _key(2, 1))
    policy = _policy(tmp_path, outbreak=2)
    rob.enqueue(d, policy, st, now=NOW)
    keys = Keys()
    out = _run(policy, st, keys, LATER)
    assert [w for _, w in out].count("applied") == 2
    assert [w for _, w in out].count("outbreak cap reached: 2 action(s) in the last hour") == 1
    out = _run(policy, st, keys, LATER + timedelta(hours=1))
    assert [w for _, w in out] == ["applied"]
    assert sorted(keys.status) == sorted([KEY, _key(1, 1).credential, _key(2, 1).credential])
    assert verify(st.folder / mode.LEDGER).ok


def test_a_credential_off_the_list_cant_use_it(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    policy = _policy(tmp_path)
    [a] = rob.enqueue(d, policy, st, now=NOW)[0]
    # A forged or stale outbreak action for a key that isn't on the list, or only nearly is.
    for cred in ("AKIA000000099EXAMPLE", KEY.lower(), KEY + " ", "AKIA*"):
        fake = a.model_copy(update={"id": "RFX-X-" + digest(cred)[:10], "credential": cred})
        st.actions[fake.id] = fake
    out = dict(_run(policy, st, Keys(), LATER))
    for cred in ("AKIA000000099EXAMPLE", KEY.lower(), KEY + " ", "AKIA*"):
        assert "isn't a Confirmed credential on declaration" in out[cred]
    assert out[KEY] == "applied"


def test_a_possible_credential_is_never_contained(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    _declare(folder, st.folder, ledger=st.ledger)
    possible = _key(3, 1).model_copy(update={"grade": "possible"})
    d = _listed(st.folder, possible)
    added, _ = rob.enqueue(d, _policy(tmp_path), st, now=NOW)
    assert possible.credential not in {a.credential for a in added}


def test_a_decoy_alert_cant_spend_it(folder: Path, tmp_path: Path) -> None:
    """Normal actions use the normal caps even on a listed credential; outbreak actions don't
    use them up."""
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    policy = _policy(tmp_path, outbreak=5)
    [ob] = rob.enqueue(d, policy, st, now=NOW)[0]
    for n in range(3):  # three alert-driven actions on decoy keys; per_hour is 1
        a = ob.model_copy(
            update={
                "id": f"RFX-X-decoy{n:05d}",
                "decision": f"RFX-D-decoy{n}",
                "alert": f"RFX-A-decoy{n}",
                "policy": "aws-keys",
                "wave": None,
                "credential": f"AKIA00000000{n}0DECOY"[:20],
                "target": Target(
                    provider="aws", where=ACCOUNT, user="decoy", access_key_id=f"D{n}"
                ),
            }
        )
        st.actions[a.id] = a
    out = _run(policy, st, Keys(), LATER)
    whats = [w for _, w in out]
    assert whats.count("applied") == 2  # the outbreak key, and one decoy under per_hour 1
    assert whats.count("cap reached: 1 action(s) in the last hour") == 2


# -- Every other guard is unchanged --------------------------------------------------------------


def test_off_by_default_it_queues_but_never_acts(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    policy = _policy(tmp_path, outbreak=0)
    rob.enqueue(d, policy, st, now=NOW)
    assert _run(policy, st, Keys(), LATER) == [
        (KEY, "caps.outbreak is 0 (off): outbreak mode queues but doesn't act")
    ]
    assert (
        load(
            ROOT / "src" / "reflex_responder" / "react" / "example.yaml", today=date(2026, 3, 16)
        ).caps.outbreak
        == 0
    )


def test_the_ratify_window_still_applies(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    policy = _policy(tmp_path)
    [a] = rob.enqueue(d, policy, st, now=NOW)[0]
    assert a.due_at == NOW + timedelta(minutes=10)
    assert _run(policy, st, Keys(), NOW + timedelta(minutes=9)) == []


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ("stop", "kill switch"),
        ("dry", "dry run"),
        ("shadow", "not react"),
        ("scope", "outside the policy's scope"),
        ("never", "never-list"),
        ("tier2", "Tier 2"),
        ("unresolved", "target unresolved"),
    ],
)
def test_the_other_guards_come_first(folder: Path, tmp_path: Path, change: str, says: str) -> None:
    st = State(tmp_path / "state")
    d = _declare(folder, st.folder, ledger=st.ledger)
    text = POLICY
    if change == "shadow":
        text = text.replace("mode: react", "mode: shadow")
    if change == "scope":
        text = text.replace(ACCOUNT, "222222222222")
    if change == "never":
        text = text.replace("*break-glass*", "*api-deploy*")
    policy = _policy(tmp_path, text=text)
    [a] = rob.enqueue(d, policy, st, now=NOW)[0]
    if change == "stop":
        (st.folder / STOP_FILE).write_text("", encoding="utf-8")
    if change == "tier2":
        a.action = "github.revoke_token"
    if change == "unresolved":
        a.unresolved = "the inventory names no IAM user ARN"
    keys = Keys()
    [(_, what)] = _run(policy, st, keys, LATER, execute=change != "dry")
    assert says in what
    assert keys.status == {}


def test_waves_go_in_order(folder: Path, tmp_path: Path) -> None:
    st = State(tmp_path / "state")
    _declare(folder, st.folder, ledger=st.ledger)
    d = _listed(st.folder, _key(4, 2), _key(5, 3))
    policy = _policy(tmp_path)
    rob.enqueue(d, policy, st, now=NOW)
    keys = Keys()
    out = _run(policy, st, keys, LATER)  # in one pass: wave 1, then 2, then 3
    assert [c for c, w in out if w == "applied"] == [
        KEY,
        _key(4, 2).credential,
        _key(5, 3).credential,
    ]
    # With wave 1 held (vetoed later, say), wave 2 waits.
    st2 = State(tmp_path / "state2")
    d2 = mode.declare(
        folder, st2.folder, span=timedelta(hours=1), reason="again", now=NOW, ledger=st2.ledger
    )
    d2.credentials.append(_key(4, 2))
    (st2.folder / mode.DECLARATION).write_text(d2.model_dump_json(), encoding="utf-8")
    added, _ = rob.enqueue(d2, policy, st2, now=NOW)
    first = next(a for a in added if a.wave == 1)
    first.due_at = LATER + timedelta(hours=1)  # not due yet
    held = dict(_run(policy, st2, Keys(), LATER))
    assert held[_key(4, 2).credential] == "wave 2 waits for wave 1"


# -- In the ledger ---------------------------------------------------------------------------------


def test_declaration_its_hash_and_its_end_are_in_the_ledger(folder: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    d = _declare(folder, state)
    ended = mode.end(state, reason="all rotated", now=NOW + timedelta(hours=3))
    lines = [json.loads(x) for x in (state / mode.LEDGER).read_text("utf-8").splitlines()]
    assert [x["op"] for x in lines] == ["outbreak_declare", "outbreak_end"]
    assert lines[0]["params_digest"] == digest(mode.declare_params(d))
    assert d.exposure_sha256 == op.read_exposure(folder)["_sha256"]
    assert lines[1]["params_digest"] == digest(
        {"declaration": d.id, "exposure_sha256": d.exposure_sha256}
    )
    assert ended.ended_at == NOW + timedelta(hours=3)
    assert verify(state / mode.LEDGER).ok


def test_a_plan_from_another_exposure_list_is_refused(folder: Path, tmp_path: Path) -> None:
    exposure = json.loads((folder / "exposure.json").read_text("utf-8"))
    exposure["exposures"] = exposure["exposures"][:1]
    (folder / "exposure.json").write_text(json.dumps(exposure), encoding="utf-8")
    with pytest.raises(ValueError, match="another exposure list"):
        _declare(folder, tmp_path / "state")


def test_cli_declare_react_end(folder: Path, tmp_path: Path) -> None:
    state = tmp_path / "state"
    r = runner.invoke(
        app,
        ["outbreak", "declare", str(folder), "--state", str(state), "--expires", "2h",
         "--reason", "changed-files compromise"],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    assert "Exposure list sha256" in r.output
    policy = tmp_path / "react.yaml"
    policy.write_text(POLICY.replace("{outbreak}", "0"), encoding="utf-8")
    r = runner.invoke(app, ["react", "--apply-due", "--policy", str(policy), "--state", str(state)])
    assert "queued 1 action(s)" in r.output, r.output
    assert "caps.outbreak is 0" in r.output
    r = runner.invoke(
        app,
        [
            "outbreak",
            "declare",
            str(folder),
            "--state",
            str(state),
            "--reason",
            "x",
            "--expires",
            "72h",
        ],
    )
    assert r.exit_code == 1
    r = runner.invoke(app, ["outbreak", "end", "--state", str(state), "--reason", "done"])
    assert r.exit_code == 0, r.output
