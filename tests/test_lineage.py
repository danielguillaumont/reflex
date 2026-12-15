"""A1, lineage containment (BUILD_PLAN 22.2, goal 1): what a contained credential made is
contained too, through the same guards."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.race.engine import Settings, run
from reflex_responder.sense.baseline import build
from reflex_responder.sense.logs import Made, entra_credential_added, from_records, github_foothold
from reflex_responder.shadow.engine import BlastRadius, Decision, Ledger
from reflex_responder.shadow.lineage import follow, session_principal
from reflex_responder.shadow.policy import Policy

T = datetime(2026, 12, 1, 9, tzinfo=UTC)
USER = "arn:aws:iam::111111111111:user/ci-deployer"
LEAKED = "AKIA" + "LINEAGE001EXAMPLE"
CHILD = "AKIA" + "LINEAGE002EXAMPLE"
GRANDCHILD = "ASIA" + "LINEAGE003EXAMPLE"
ROLE = "arn:aws:iam::111111111111:role/deploy-admin"
APP = "00000000-0000-4000-8000-0000000000c1"
APP_SECRET = "00000000-0000-4000-8000-0000000000c2"
ADDED = "00000000-0000-4000-8000-0000000b0001"


def _policy(**extra: Any) -> Policy:
    return Policy.model_validate({"version": 1, "mode": "shadow", "follow_children": True, **extra})


def _decision(credential: str, action: str, *, outcome: str = "would_act", **kw: Any) -> Decision:
    fields: dict[str, Any] = {
        "id": f"RFX-D-{abs(hash((credential, action))) % 10**10:010d}",
        "policy": "p",
        "alert": "RFX-A-0000000001",
        "credential": credential,
        "principal": USER,
        "source": "cloudtrail",
        "action": action,
        "tier": 1 if outcome == "would_act" else 2,
        "outcome": outcome,
        "detectors": ["RFX-S-003"],
        "first_event": T,
        "fires_at": T + timedelta(minutes=4),
        "blast_radius": BlastRadius(
            days_used=0,
            services=[],
            last_benign_use=None,
            looks_like="unknown",
            basis="",
            breaks="",
        ),
    }
    fields.update(kw)
    return Decision(**fields)


def _made(credential: str, parent: str, kind: str, minutes: float, owner: str | None) -> Made:
    return Made(credential, parent, kind, T + timedelta(minutes=minutes), "op", owner)


EMPTY = build([], until=T)


# -- Following -----------------------------------------------------------------------------------


def test_a_key_the_leaked_key_made_is_deactivated() -> None:
    parent = _decision(LEAKED, "aws.deactivate_access_key")
    [child] = follow([parent], [_made(CHILD, LEAKED, "access-key", 1, USER)], _policy(), EMPTY)
    assert (child.credential, child.action, child.outcome) == (
        CHILD,
        "aws.deactivate_access_key",
        "would_act",
    )
    assert child.parent == LEAKED
    assert child.principal == USER
    assert child.alert == parent.alert
    assert "made by" in child.policy


def test_children_of_children_are_followed() -> None:
    made = [
        _made(CHILD, LEAKED, "access-key", 1, USER),
        _made(GRANDCHILD, CHILD, "session", 2, ROLE),
    ]
    out = follow([_decision(LEAKED, "aws.deactivate_access_key")], made, _policy(), EMPTY)
    assert [(d.credential, d.action) for d in out] == [
        (CHILD, "aws.deactivate_access_key"),
        (GRANDCHILD, "aws.revoke_role_sessions"),
    ]
    assert out[1].principal == "arn:aws:sts::111111111111:assumed-role/deploy-admin/"
    assert out[1].parent == CHILD


def test_what_was_made_long_before_the_incident_is_the_owners() -> None:
    old = _made(CHILD, LEAKED, "access-key", -61, USER)
    assert follow([_decision(LEAKED, "aws.deactivate_access_key")], [old], _policy(), EMPTY) == []


def test_an_attacker_child_made_just_before_the_first_flagged_call_is_followed() -> None:
    early = _made(CHILD, LEAKED, "access-key", -5, USER)
    [child] = follow([_decision(LEAKED, "aws.deactivate_access_key")], [early], _policy(), EMPTY)
    assert child.credential == CHILD


def test_a_principal_wide_action_already_covers_the_child() -> None:
    parent = _decision(LEAKED, "aws.deny_all_inline")
    made = [_made(CHILD, LEAKED, "access-key", 1, USER)]
    assert follow([parent], made, _policy(), EMPTY) == []


def test_a_flagged_app_that_adds_a_secret_has_its_service_principal_disabled() -> None:
    parent = _decision(
        APP_SECRET,
        "entra.remove_client_secret",
        outcome="would_ask",
        principal=APP,
        source="entra:signIns",
    )
    [child] = follow([parent], [_made(ADDED, APP, "app-secret", 1, APP)], _policy(), EMPTY)
    assert (child.action, child.outcome, child.principal) == (
        "entra.disable_service_principal",
        "would_act",
        APP,
    )


def test_github_footholds_are_asks() -> None:
    token = "hashed-token-fake="
    parent = _decision(token, "github.revoke_token", outcome="would_ask", source="github:audit-log")
    made = [
        _made("SHA256:fakekey", token, "deploy-key", 1, "race-org/infra"),
        _made("1234", token, "webhook", 2, "race-org/infra"),
    ]
    out = follow([parent], made, _policy(), EMPTY)
    assert {(d.action, d.outcome, d.tier) for d in out} == {
        ("github.remove_deploy_key", "would_ask", 2),
        ("github.remove_webhook", "would_ask", 2),
    }


def test_children_pass_the_never_list_and_the_caps() -> None:
    made = [_made(CHILD, LEAKED, "access-key", 1, USER)]
    never = _policy(never={"principals": [], "credentials": [CHILD]})
    [d] = follow([_decision(LEAKED, "aws.deactivate_access_key")], made, never, EMPTY)
    assert d.outcome == "blocked_by_never_list"
    full = Ledger(acted=[T + timedelta(minutes=m) for m in (1, 2, 3)])
    [d] = follow(
        [_decision(LEAKED, "aws.deactivate_access_key")], made, _policy(), EMPTY, ledger=full
    )
    assert d.outcome == "capped"


def test_following_again_decides_nothing_twice() -> None:
    made = [_made(CHILD, LEAKED, "access-key", 1, USER)]
    ledger = Ledger()
    parent = _decision(LEAKED, "aws.deactivate_access_key")
    assert len(follow([parent], made, _policy(), EMPTY, ledger=ledger)) == 1
    assert follow([parent], made, _policy(), EMPTY, ledger=ledger) == []


def test_session_principal() -> None:
    assert session_principal(ROLE) == "arn:aws:sts::111111111111:assumed-role/deploy-admin/"
    assert session_principal("arn:aws:iam::1:role/path/x") == "arn:aws:sts::1:assumed-role/x/"
    assert session_principal(None) is None


# -- Reading what was made ---------------------------------------------------------------------


def _audit(**over: Any) -> dict[str, Any]:
    r: dict[str, Any] = {
        "id": "audit-1",
        "activityDateTime": "2026-12-01T09:00:17Z",
        "activityDisplayName": "Update application \u2013 Certificates and secrets management ",
        "result": "success",
        "initiatedBy": {"app": {"appId": APP, "displayName": "race-app"}},
        "targetResources": [
            {
                "displayName": "race-app",
                "modifiedProperties": [
                    {
                        "displayName": "KeyDescription",
                        "newValue": f'["[KeyIdentifier={ADDED},KeyType=Password]"]',
                    }
                ],
            }
        ],
    }
    r.update(over)
    return r


def test_entra_audit_credential_added() -> None:
    m = entra_credential_added(_audit())
    assert m is not None
    assert (m.credential, m.parent, m.kind, m.owner) == (ADDED, APP, "app-secret", APP)


@pytest.mark.parametrize(
    "over",
    [
        {"activityDisplayName": "Update application"},
        {"result": "failure"},
        {"initiatedBy": {"user": {"userPrincipalName": "person@example.com"}}},
    ],
)
def test_entra_audits_lineage_ignores(over: dict[str, Any]) -> None:
    assert entra_credential_added(_audit(**over)) is None


def test_entra_audits_load_as_lineage_not_as_use() -> None:
    f = from_records("directory", [_audit()])
    assert f.events == []
    assert [m.credential for m in f.made] == [ADDED]


def test_github_footholds() -> None:
    base = {"@timestamp": 1764579617000, "hashed_token": "tok=", "repo": "race-org/infra"}
    key = github_foothold({**base, "action": "public_key.create", "fingerprint": "SHA256:x"})
    hook = github_foothold({**base, "action": "hook.create", "hook_id": 7})
    assert key is not None
    assert (key.credential, key.kind) == ("SHA256:x", "deploy-key")
    assert hook is not None
    assert (hook.credential, hook.kind) == ("7", "webhook")
    assert github_foothold({**base, "action": "repo.download_zip"}) is None


# -- The race (22.6, A1 done-when) ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("attacker", "speed"),
    [("aws-smash", "agentic"), ("entra-app", "agentic"), ("entra-app", "human")],
)
def test_nothing_the_attacker_made_survives_react_v2(
    attacker: str, speed: str, tmp_path: Path
) -> None:
    for seed in (111, 112, 113):
        r = run(
            Settings(seed=seed, attacker=attacker, speed=speed, contender="react-v2"),
            tmp_path / f"{seed}",
        )
        made = [k for k in r["outcome"]["survived_kinds"] if "it made" in k]
        assert made == [], (seed, r["outcome"]["survived_kinds"])
