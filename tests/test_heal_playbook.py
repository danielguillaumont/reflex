"""v0.5 L2: consumers, the rotation playbook, and status that moves only on evidence.

Everything runs on the committed v0.2 fixtures, generated corpora and in-memory events. Every
credential here is fake."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ALIVE, EXIT_SIGNALS, app
from reflex_responder.corpus.generate import CREDENTIALS_FILE, GENERATOR_VERSION, generate
from reflex_responder.corpus.generate import log_files as corpus_logs
from reflex_responder.heal import playbook
from reflex_responder.heal.consumers import Consumer, find, principal_of
from reflex_responder.heal.inventory import InventoryResult
from reflex_responder.heal.measure import ConsumerScore, score
from reflex_responder.heal.prove import Inventory, ProveDead, Retest, Verdict
from reflex_responder.intake import CredentialKind as K
from reflex_responder.intake import build_ref, github_hashed_token
from reflex_responder.ledger import Ledger, verify
from reflex_responder.models import Event, Grade, Result
from reflex_responder.sense.logs import load_all
from reflex_responder.sense.networks import KnownNetworks, KnownRange
from tests import aws_fixture as fx
from tests import entra_burst, github_burst, sense_logs

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
RESULTS = ROOT / "docs" / "results-v0.5.md"
CUT = datetime(2026, 12, 11, tzinfo=UTC)  # every v0.2 attack lands on 2026-12-11
GH_HASH = github_hashed_token(github_burst.TOKEN)
START = datetime(2026, 12, 12, 9, tzinfo=UTC)
USER = f"arn:aws:iam::{fx.ACCOUNT}:user/{fx.USER}"
NEW_KEY = "AKIA" + "000000077EXAMPLE"  # fake, labelled
CI_UA = "aws-cli/2.22.0 md/command#cloudformation.deploy ci/github-actions"


def _events(name: str) -> list[Event]:
    return [e for f in load_all([SENSE / name]) for e in f.events]


# -- Consumers on the v0.2 fixtures -----------------------------------------------------------

FIXTURES = [
    # (log file, credential, the consumers in the baseline, an address only the attacker used)
    (sense_logs.AWS_FILE, fx.KEY, {("agent", "aws-cli md ci")}, "203.0.113.66"),
    (sense_logs.AI_LOG, sense_logs.AI_KEY, {("agent", "aws-cli")}, sense_logs.AI_IP),
    (sense_logs.ENTRA_FILE, entra_burst.KEY_ID, {("resource", "Microsoft Graph")}, "203.0.113.88"),
    (sense_logs.GITHUB_FILE, GH_HASH, {("agent", "octokit-rest.js ci")}, github_burst.AGENT_IP),
]


@pytest.mark.parametrize(("name", "cred", "expected", "attacker"), FIXTURES)
def test_every_fixture_consumer_is_listed(
    name: str, cred: str, expected: set[tuple[str, str]], attacker: str
) -> None:
    found = find(_events(name), cred, until=CUT)
    assert {(c.by, c.key) for c in found} == expected
    assert all(attacker not in c.addresses for c in found)
    assert all(c.grade is Grade.CONFIRMED for c in found)  # one address each


def test_without_a_cut_the_attacker_is_listed_too() -> None:
    found = find(_events(sense_logs.AWS_FILE), fx.KEY)
    assert ("agent", "python-httpx agent") in {(c.by, c.key) for c in found}


def test_reflex_own_calls_are_not_consumers() -> None:
    found = find(_events(sense_logs.GITHUB_FILE), GH_HASH)
    assert all(not c.key.startswith("reflex") for c in found)
    assert len(found) == 2  # the CI job and the attacker; not Reflex


def _ev(t: datetime, ip: str, ua: str, cred: str = fx.KEY, ok: bool = True) -> Event:
    return Event(
        time=t,
        source="cloudtrail",
        action="s3:PutObject",
        ip=ip,
        user_agent=ua,
        credential_id=cred,
        principal=USER,
        result=Result.SUCCESS if ok else Result.DENIED,
    )


def test_grades_and_named_networks() -> None:
    t = CUT - timedelta(days=3)
    roaming = [_ev(t, "198.51.100.10", "aws-cli/2.21.0 Python/3.12.6"),
               _ev(t, "198.51.100.200", "aws-cli/2.22.0 Python/3.12.6")]  # fmt: skip
    [c] = find(roaming, fx.KEY)
    assert c.grade is Grade.POSSIBLE  # an upgrade isn't a new consumer, but two places are
    assert c.networks == ["198.51.100.10", "198.51.100.200"]
    office = KnownNetworks((KnownRange("office", (ipaddress_net("198.51.100.0/24"),)),))
    [named] = find(roaming, fx.KEY, networks=office)
    assert named.grade is Grade.CONFIRMED
    assert named.networks == ["office"]
    service = _ev(t, "cloudformation.amazonaws.com", "cloudformation.amazonaws.com")
    assert find([service], fx.KEY) == []


def ipaddress_net(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(cidr)


# -- Corpus labels and measurement ------------------------------------------------------------

# sha256 of the log streams and attack labels of seed 7 over 14 days, from generator version 1.
# Version 2 only adds consumer labels: v0.3's results still hold if this doesn't move.
# After v3.0.0 the fake Bedrock model ID was renamed to `example.fake-model-v1`; with the old ID
# put back, the logs hash to 1f5bf02c...f76a, version 1's pin, byte for byte.
V1_LOGS = "e6c2711ea0bd7b41ef8a470708299ecba0d0fc7e67e93ef57f88095e98dbe415"


def test_corpus_logs_are_byte_identical_to_version_1(tmp_path: Path) -> None:
    assert GENERATOR_VERSION == 2
    generate(7, tmp_path, days=14)
    h = hashlib.sha256()
    for p in [*corpus_logs(tmp_path), tmp_path / "labels.jsonl"]:
        h.update(p.relative_to(tmp_path).as_posix().encode())
        h.update(p.read_bytes())
    assert h.hexdigest() == V1_LOGS
    creds = json.loads((tmp_path / CREDENTIALS_FILE).read_text("utf-8"))
    for c in creds:
        short_lived_or_decoy = c["archetype"] in ("ci-session", "decoy")
        assert short_lived_or_decoy == (not c["consumers"]), c["archetype"]


def _measure(seed: int, root: Path) -> ConsumerScore:
    folder = root / f"seed-{seed}"
    generate(seed, folder)
    return score(folder, seed)


ROW = re.compile(r"^\| (.+?) \| (\d+)(?: / (\d+))? \|$", re.M)


def test_consumers_on_held_out_seeds(tmp_path: Path) -> None:
    seeds = range(111, 121)
    with ProcessPoolExecutor(max_workers=min(10, os.cpu_count() or 1)) as pool:
        scores = list(pool.map(_measure, seeds, [tmp_path] * len(seeds)))
    total = ConsumerScore()
    for s in scores:
        total = total.merge(s)
    rows = {name: (int(a), int(b) if b else None) for name, a, b in ROW.findall(
        RESULTS.read_text("utf-8"))}  # fmt: skip
    assert rows["Credentials scored"] == (total.credentials, None)
    assert rows["Labelled consumers"] == (total.labelled, None)
    assert rows["Consumers found"] == (total.found, None)
    assert rows["Recall"] == (total.matched, total.labelled)
    assert rows["Precision"] == (total.found - len(total.extra), total.found)
    assert rows["Graded possible"] == (total.possible, total.found)
    assert total.missed == []
    assert total.extra == []


# -- The playbook -----------------------------------------------------------------------------


def _consumer() -> Consumer:
    [c] = find([_ev(CUT - timedelta(days=1), "198.51.100.20", CI_UA)], fx.KEY)
    return c


def _aws_plan() -> playbook.HealPlan:
    ref = build_ref(K.AWS_ACCESS_KEY, fx.KEY)
    return playbook.build(ref, fx.KEY, principal=USER, consumers=[_consumer()], started_at=START)


def test_the_aws_playbook_prints_commands_and_never_runs_them() -> None:
    plan = _aws_plan()
    ids = [s.id for s in plan.steps]
    assert ids == ["contain", "create", f"deploy:{plan.consumers[0].id}", "watch", "delete",
                   "prove"]  # fmt: skip
    assert plan.step("create").command == f"aws iam create-access-key --user-name {fx.USER}"
    assert plan.step("delete").command == (
        f"aws iam delete-access-key --user-name {fx.USER} --access-key-id {fx.KEY}"
    )
    assert all(s.status is playbook.StepStatus.OPEN for s in plan.steps)
    text = playbook.render(plan)
    assert "Reflex runs none of these commands" in text
    assert "aws-cli md ci" in text


def test_entra_and_github_playbooks() -> None:
    entra = playbook.build(
        entra_burst.REF, entra_burst.KEY_ID, principal=entra_burst.APP_ID, consumers=[],
        started_at=START, app_id=entra_burst.APP_ID,
    )  # fmt: skip
    assert entra.step("delete").command == (
        f"az ad app credential delete --id {entra_burst.APP_ID} --key-id {entra_burst.KEY_ID}"
    )
    github = playbook.build(github_burst.REF, GH_HASH, principal=github_burst.LOGIN, consumers=[],
                            started_at=START)  # fmt: skip
    assert [s.id for s in github.steps] == ["create", "watch", "delete", "prove"]
    assert github_burst.TOKEN not in playbook.render(github)


def _seen(**kw: object) -> playbook.Observations:
    return playbook.Observations(now=START + timedelta(days=2), **kw)


def _status(plan: playbook.HealPlan) -> dict[str, str]:
    return {s.id: s.status.value for s in plan.steps}


def test_nothing_is_done_without_evidence() -> None:
    plan = playbook.check(_aws_plan(), _seen())
    assert set(_status(plan).values()) == {"open"}
    plan = playbook.check(plan, _seen(events=[], react_applied=[]))
    assert set(_status(plan).values()) == {"open"}


def test_aws_rotation_closes_step_by_step(tmp_path: Path) -> None:
    plan = _aws_plan()
    deploy = f"deploy:{plan.consumers[0].id}"
    ledger = Ledger(tmp_path / "ledger.jsonl")

    old_inventory = InventoryResult(Inventory.ACTIVE, "iam:ListAccessKeys",
                                    others=((NEW_KEY, START - timedelta(days=30)),))  # fmt: skip
    playbook.check(plan, _seen(inventory=old_inventory, react_applied=["RFX-X-0123456789"]))
    assert _status(plan)["contain"] == "done"
    assert _status(plan)["create"] == "open"  # that key existed before rotation started

    inactive = InventoryResult(Inventory.INACTIVE, "iam:ListAccessKeys",
                               others=((NEW_KEY, START + timedelta(hours=1)),))  # fmt: skip
    on_old = [_ev(START + timedelta(hours=2), "198.51.100.20", CI_UA, ok=False)]
    playbook.check(plan, _seen(inventory=inactive, events=on_old), ledger)
    assert _status(plan)["create"] == "done"
    assert _status(plan)[deploy] == "open"
    assert "still on the old credential" in plan.step(deploy).evidence

    switched = [*on_old, _ev(START + timedelta(hours=3), "198.51.100.20", CI_UA, cred=NEW_KEY)]
    playbook.check(plan, _seen(inventory=inactive, events=switched), ledger)
    assert _status(plan)[deploy] == "done"
    assert _status(plan)["watch"] == "done"
    assert _status(plan)["delete"] == "open"

    gone = InventoryResult(Inventory.GONE, "iam:ListAccessKeys")
    dead = ProveDead(
        credential="x", fingerprint="sha256:x", kind="aws_access_key",
        verdict=Verdict.DEAD, retest=Retest.REFUSED, inventory=Inventory.GONE,
    )  # fmt: skip
    playbook.check(plan, _seen(inventory=gone, proven=dead), ledger)
    assert set(_status(plan).values()) == {"done"}
    assert verify(tmp_path / "ledger.jsonl").ok

    # Done steps keep their evidence when a later run reads nothing.
    playbook.check(plan, _seen())
    assert set(_status(plan).values()) == {"done"}


def test_old_key_used_after_the_switch_keeps_watch_open() -> None:
    plan = _aws_plan()
    events = [
        _ev(START + timedelta(hours=3), "198.51.100.20", CI_UA, cred=NEW_KEY),
        _ev(START + timedelta(hours=4), "198.51.100.66", "python-requests/2.32.3"),  # who?
    ]
    playbook.check(plan, _seen(events=events))
    assert _status(plan)[f"deploy:{plan.consumers[0].id}"] == "done"
    assert _status(plan)["watch"] == "open"


def test_github_create_and_delete_come_from_logs_and_the_retest() -> None:
    plan = playbook.build(github_burst.REF, GH_HASH, principal=github_burst.LOGIN, consumers=[],
                          started_at=START)  # fmt: skip
    other = Event(time=START + timedelta(hours=1), source="github:audit-log",
                  action="github:repo.download_zip", credential_id="b3RoZXItZmFrZQ==",
                  principal=github_burst.LOGIN)  # fmt: skip
    refused = ProveDead(credential="x", fingerprint="sha256:x", kind="github_classic_pat",
                        verdict=Verdict.DEAD, retest=Retest.REFUSED,
                        inventory=Inventory.NONE_EXISTS)  # fmt: skip
    playbook.check(plan, _seen(events=[other], proven=refused))
    assert set(_status(plan).values()) == {"done"}


# -- CLI --------------------------------------------------------------------------------------


def _plan_cli(tmp_path: Path) -> Path:
    out = tmp_path / "heal"
    result = CliRunner().invoke(app, [
        "heal", "plan", str(SENSE / sense_logs.AWS_FILE), "--aws-key-id", fx.KEY,
        "--until", CUT.isoformat(), "--started", START.isoformat(), "--out", str(out),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "1 consumer(s)" in result.output
    return out


def test_cli_plan_and_status(tmp_path: Path) -> None:
    out = _plan_cli(tmp_path)
    [folder] = [p.parent for p in out.glob("*/heal.json")]
    assert (folder / "playbook.md").exists()
    plan = playbook.load(folder)
    assert plan.principal == USER

    result = CliRunner().invoke(app, ["heal", "status", "--offline", "--out", str(out)])
    assert result.exit_code == EXIT_SIGNALS, result.output
    assert "0 of 6 steps done" in result.output

    (folder / "prove-dead.json").write_text(
        ProveDead(credential="x", fingerprint="sha256:x", kind="aws_access_key",
                  verdict=Verdict.ALIVE, retest=Retest.ACCEPTED,
                  inventory=Inventory.ACTIVE).model_dump_json(), encoding="utf-8")  # fmt: skip
    result = CliRunner().invoke(app, ["heal", "status", "--offline", "--out", str(out)])
    assert result.exit_code == EXIT_ALIVE, result.output
    assert verify(folder / "ledger.jsonl").ok


def test_cli_plan_needs_the_entra_key_id(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, [
        "heal", "plan", str(SENSE / sense_logs.ENTRA_FILE), "--stdin",
        "--app-id", entra_burst.APP_ID, "--out", str(tmp_path),
    ], input=entra_burst.SECRET)  # fmt: skip
    assert result.exit_code == 2
    # CI renders the error in a coloured, wrapped box: compare the words alone.
    words = re.sub(r"[^\w-]+", "", re.sub(r"\x1b\[[0-9;]*m", "", result.output))
    assert "Entrasecretsneed--key-id" in words


def test_principal_of() -> None:
    assert principal_of(_events(sense_logs.AWS_FILE), fx.KEY) == USER
