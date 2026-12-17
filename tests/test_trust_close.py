"""v9.0 K3: closing a trust in an order that holds, and proving it."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reflex_responder.cli import app
from reflex_responder.trust import close as tc

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "fixtures" / "trust" / "example"
A = "111111111111"
GH = f"arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com"
T0 = datetime(2026, 12, 2, 12, tzinfo=UTC)
ATTACKER = "repo:example-org/infra:ref:refs/heads/evil"  # a branch the narrowed trust drops
run = CliRunner().invoke


def _time(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def exchange(
    role: str, sub: str, key: str, t: datetime, ip: str = "203.0.113.20"
) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventTime": _time(t),
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRoleWithWebIdentity",
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "aws-sdk-js/3.0 fake",
        "userIdentity": {"type": "WebIdentityUser", "userName": sub, "identityProvider": GH},
        "requestParameters": {"roleArn": f"arn:aws:iam::{A}:role/{role}", "roleSessionName": "gha"},
        "responseElements": {
            "subjectFromWebIdentityToken": sub,
            "provider": GH,
            "credentials": {"accessKeyId": key},
        },
        "eventID": f"x-{key}-{t.timestamp():.0f}",
        "recipientAccountId": A,
    }


def call(
    role: str, key: str, t: datetime, name: str = "ListBuckets", **extra: Any
) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventTime": _time(t),
        "eventSource": "iam.amazonaws.com" if name == "CreateAccessKey" else "s3.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.7",
        "userAgent": "aws-cli/2.0 fake",
        "userIdentity": {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{A}:assumed-role/{role}/gha",
            "accessKeyId": key,
        },
        "eventID": f"c-{key}-{name}-{t.timestamp():.0f}",
        "recipientAccountId": A,
        **extra,
    }


def trail(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps({"Records": records}), encoding="utf-8")
    return path


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    incident = trail(
        tmp_path / "incident.json",
        [
            exchange("deploy-org", ATTACKER, "ASIATRUSTCLOSE000001", T0 - timedelta(hours=2)),
            call(
                "deploy-org",
                "ASIATRUSTCLOSE000001",
                T0 - timedelta(hours=1),
                "CreateAccessKey",
                requestParameters={"userName": "backdoor"},
                responseElements={
                    "accessKey": {"accessKeyId": "AKIATRUSTFAKE0000001", "userName": "backdoor"}
                },
            ),
        ],
    )
    out = tmp_path / "trust"
    args = ["--aws", str(EX / "roles.json"), "--repos", str(EX / "repos.json")]
    assert (
        run(app, ["trust", "map", str(EX / "cloudtrail.json"), *args, "--out", str(out)]).exit_code
        == 5
    )
    got = run(
        app,
        [
            "trust",
            "close",
            str(EX / "cloudtrail.json"),
            str(incident),
            "--dir",
            str(out),
            "--trust",
            "deploy-org",
        ],
    )
    assert got.exit_code == 0, got.output
    return out


def test_the_plan_narrows_before_it_revokes_and_lists_what_was_made(folder: Path) -> None:
    data = tc.read(folder)
    assert [s["kind"] for s in data["steps"]] == ["narrow-trust", "revoke-sessions", "review-made"]
    trust = next(iter(data["trusts"].values()))
    assert ATTACKER in trust["subjects"]
    assert trust["made"][0]["credential"] == "AKIATRUSTFAKE0000001"
    assert "AKIATRUSTFAKE0000001" in (folder / "close.md").read_text("utf-8")


def test_no_step_can_be_marked_before_an_earlier_one(folder: Path) -> None:
    refused = run(app, ["trust", "mark", "2", "--reason", "revoked", "--dir", str(folder)])
    assert refused.exit_code == 3
    assert "step 1 (narrow-trust) is still open" in refused.output
    for step in ("1", "2", "3"):
        assert (
            run(app, ["trust", "mark", step, "--reason", "done", "--dir", str(folder)]).exit_code
            == 0
        )


def _mark_all(folder: Path, at: datetime) -> None:
    for step in ("1", "2", "3"):
        tc.mark(folder, step, "done by a person", at)


def test_a_re_mint_reopens_the_narrowing(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder, T0)
    later = trail(
        tmp_path / "later.json",
        [exchange("deploy-org", ATTACKER, "ASIATRUSTCLOSE000002", T0 + timedelta(hours=1))],
    )
    out = run(app, ["trust", "status", str(later), "--dir", str(folder)])
    assert out.exit_code == 9
    assert "Reopened step 1" in out.output
    data = tc.read(folder)
    assert data["steps"][1]["reopened"] == "an earlier step was reopened"


def test_an_older_session_used_after_the_revoke_reopens_it(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder, T0)
    later = trail(
        tmp_path / "later.json",
        [
            call("deploy-org", "ASIATRUSTCLOSE000001", T0 + timedelta(minutes=30)),
            exchange(
                "deploy-org",
                "repo:example-org/app:ref:refs/heads/main",
                "ASIATRUSTCLOSE000003",
                T0 + timedelta(hours=2),
            ),
        ],
    )
    out = run(app, ["trust", "status", str(later), "--dir", str(folder)])
    assert out.exit_code == 9
    assert "Reopened step 2: session ASIATRUSTCLOSE000001" in out.output


def test_a_denied_call_after_the_revoke_is_the_revoke_working(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder, T0)
    later = trail(
        tmp_path / "later.json",
        [
            call(
                "deploy-org",
                "ASIATRUSTCLOSE000001",
                T0 + timedelta(minutes=30),
                errorCode="AccessDenied",
            ),
            exchange(
                "deploy-org",
                "repo:example-org/app:ref:refs/heads/main",
                "ASIATRUSTCLOSE000003",
                T0 + timedelta(hours=2),
            ),
        ],
    )
    out = run(app, ["trust", "status", str(later), "--dir", str(folder)])
    assert out.exit_code == 0, out.output
    assert "Held" in out.output


def test_logs_that_end_before_the_mark_are_a_gap(folder: Path, tmp_path: Path) -> None:
    _mark_all(folder, T0)
    early = trail(
        tmp_path / "early.json",
        [
            exchange(
                "deploy-org",
                "repo:example-org/app:ref:refs/heads/main",
                "ASIATRUSTCLOSE000004",
                T0 - timedelta(hours=1),
            )
        ],
    )
    out = run(app, ["trust", "status", str(early), "--dir", str(folder)])
    assert out.exit_code == 9
    assert "before the last mark" in out.output
    out = run(app, ["trust", "status", "--dir", str(folder)])
    assert out.exit_code == 9
    assert "can't be ruled out" in out.output


def test_by_default_it_closes_what_fails_the_check(tmp_path: Path) -> None:
    out = tmp_path / "trust"
    args = [
        "--aws",
        str(EX / "roles.json"),
        "--entra",
        str(EX / "entra.json"),
        "--repos",
        str(EX / "repos.json"),
    ]
    run(app, ["trust", "map", *args, "--out", str(out)])
    assert run(app, ["trust", "close", "--dir", str(out)]).exit_code == 0
    data = tc.read(out)
    names = {t["name"] for t in data["trusts"].values()}
    assert names == {"deploy-org", "legacy-ci", "preview", "old-tool", "deployer / any-repo"}
    kinds = {s["kind"] for s in data["steps"]}
    assert {"remove-trust", "narrow-credential", "wait-out-tokens"} <= kinds


def test_an_unknown_trust_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "trust"
    run(app, ["trust", "map", "--aws", str(EX / "roles.json"), "--out", str(out)])
    assert run(app, ["trust", "close", "--dir", str(out), "--trust", "nope"]).exit_code == 1


def test_before_keeps_the_attackers_subject_out_of_the_narrowed_trust(tmp_path: Path) -> None:
    logs = trail(
        tmp_path / "all.json",
        [
            exchange(
                "deploy-org",
                "repo:example-org/app:ref:refs/heads/main",
                "ASIATRUSTCLOSE000005",
                T0 - timedelta(days=2),
            ),
            exchange("deploy-org", ATTACKER, "ASIATRUSTCLOSE000006", T0),
        ],
    )
    for cut, kept in ((None, True), (_time(T0 - timedelta(hours=1)), False)):
        out = tmp_path / f"trust-{kept}"
        args = ["trust", "map", str(logs), "--aws", str(EX / "roles.json"), "--out", str(out)]
        run(app, [*args, *(["--before", cut] if cut else [])])
        data = json.loads((out / "trust.json").read_text("utf-8"))
        t = next(t for t in data["trusts"] if t["name"] == "deploy-org")
        assert (ATTACKER in t["narrowed"]["subjects"]) is kept
        assert "repo:example-org/app:ref:refs/heads/main" in t["narrowed"]["subjects"]
    bad = run(
        app,
        [
            "trust",
            "map",
            "--aws",
            str(EX / "roles.json"),
            "--before",
            "2026-12-01T00:00:00",
            "--out",
            str(tmp_path / "x"),
        ],
    )
    assert bad.exit_code == 1


def test_a_hostile_name_stays_defanged_while_the_command_works(tmp_path: Path) -> None:
    out = tmp_path / "trust"
    run(app, ["trust", "map", "--aws", str(EX / "roles.json"), "--out", str(out)])
    data = json.loads((out / "trust.json").read_text("utf-8"))
    t = next(t for t in data["trusts"] if t["name"] == "deploy-prod")
    t["name"] = "evil https://evil.example/x [link](https://evil.example)"
    (out / "trust.json").write_text(json.dumps(data), encoding="utf-8")
    assert run(app, ["trust", "close", "--dir", str(out), "--trust", t["id"]]).exit_code == 0
    md = (out / "close.md").read_text("utf-8")
    assert "https://evil" not in md
    assert "](" not in md.replace("\\](", "")
    assert "file://trust-policy.json" in md
