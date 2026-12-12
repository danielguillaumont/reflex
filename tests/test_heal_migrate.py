"""v0.5 L3: short-lived migration. Every recommendation's JSON parses and uses only documented
keys; GitHub Actions gets OIDC, servers get Roles Anywhere, the rest get "rotate on a
schedule". All offline, all fake."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from reflex_responder.corpus.generate import CREDENTIALS_FILE, generate, load_labels, log_files
from reflex_responder.heal import migrate, playbook
from reflex_responder.heal.consumers import Consumer, find
from reflex_responder.heal.migrate import Migration, recommend
from reflex_responder.intake import CredentialKind, build_ref
from reflex_responder.models import Event, Result
from tests import aws_fixture as fx
from tests import entra_burst

T0 = datetime(2026, 12, 1, 9, tzinfo=UTC)
USER = f"arn:aws:iam::{fx.ACCOUNT}:user/{fx.USER}"
GHA = "aws-cli/2.22.0 md/command#cloudformation.deploy ci/github-actions"
JOB = "Boto3/1.35.3 md/Botocore#1.35.0 ua/2.0 cron/nightly"
LAPTOP = "aws-cli/2.21.0 Python/3.12.6 Windows/11 exe/AMD64"
VENDOR = "Vendor1Scanner/3.2 (saas; fake)"


def _consumer(
    ua: str | None, ips: list[str], *, entra: bool = False, moved: bool = False
) -> Consumer:
    """Two events per address. By default the addresses take turns, as a runner pool or an
    egress pool does; ``moved`` uses them one after another, two days apart."""
    events = []
    for i, ip in enumerate(ips):
        for rep in range(2):
            if moved:
                t = T0 + timedelta(days=2 * i, minutes=rep)
            else:
                t = T0 + timedelta(minutes=10 * i + 60 * rep)
            events.append(
                Event(
                    time=t,
                    source="entra:signIns" if entra else "cloudtrail",
                    action="graph:signIn" if entra else "s3:GetObject",
                    target="Microsoft Graph" if entra else None,
                    ip=ip,
                    user_agent=ua,
                    credential_id=fx.KEY,
                    principal=USER,
                    result=Result.SUCCESS,
                )
            )
    [c] = find(events, fx.KEY)
    return c


AWS = "aws_access_key"
ENTRA = "entra_client_secret"


@pytest.mark.parametrize(
    ("kind", "consumer", "migration"),
    [
        (AWS, lambda: _consumer(GHA, ["198.51.100.130", "198.51.100.131"]),
         Migration.GITHUB_OIDC_AWS),
        (AWS, lambda: _consumer(JOB, ["198.51.100.30"]), Migration.ROLES_ANYWHERE),
        (AWS, lambda: _consumer(JOB, ["198.51.100.30", "198.51.100.31"], moved=True),
         Migration.ROLES_ANYWHERE),  # a job that moved host
        (AWS, lambda: _consumer(LAPTOP, ["198.51.100.10"]), Migration.ROTATE),
        (AWS, lambda: _consumer(VENDOR, ["198.51.100.40", "198.51.100.41"]),
         Migration.ROTATE),  # egress pool, used at the same time
        (ENTRA, lambda: _consumer(None, ["198.51.100.100"], entra=True), Migration.ROTATE),
        ("github_classic_pat", lambda: _consumer("gh/2.63.0", ["198.51.100.10"]),
         Migration.ROTATE),
    ],
)  # fmt: skip
def test_which_migration(kind: str, consumer: Any, migration: Migration) -> None:
    c = consumer()
    rec = recommend(kind, c, principal=USER, app_id=entra_burst.APP_ID)
    assert rec.migration is migration, rec.why
    assert rec.consumer == c.id
    assert rec.why


def test_a_policy_network_named_github_marks_an_entra_consumer() -> None:
    c = _consumer(None, ["198.51.100.130"], entra=True)
    named = c.model_copy(update={"networks": ["GitHub-hosted runners"]})
    rec = recommend(ENTRA, named, principal=None, app_id=entra_burst.APP_ID)
    assert rec.migration is Migration.GITHUB_FEDERATED_ENTRA
    office = c.model_copy(update={"networks": ["office"]})
    assert recommend(ENTRA, office, principal=None).migration is Migration.ROTATE


def _docs(rec: migrate.Recommendation) -> dict[str, Any]:
    return {name: json.loads(text) for name, text in rec.documents.items()}


def _check_trust_policy(doc: dict[str, Any]) -> list[dict[str, Any]]:
    assert set(doc) <= migrate.TRUST_POLICY_KEYS
    assert doc["Version"] == "2012-10-17"
    for st in doc["Statement"]:
        assert set(st) <= migrate.STATEMENT_KEYS
    return list(doc["Statement"])


def test_github_oidc_aws_documents() -> None:
    rec = migrate.github_oidc_aws(_consumer(GHA, ["198.51.100.130"]), USER)
    [st] = _check_trust_policy(_docs(rec)["trust-policy.json"])
    assert st["Principal"] == {
        "Federated": f"arn:aws:iam::{fx.ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
    }
    assert st["Action"] == "sts:AssumeRoleWithWebIdentity"
    assert st["Condition"] == {
        "StringEquals": {
            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": "repo:<org>/<repo>:ref:refs/heads/<branch>",
        }
    }
    assert any("--client-id-list sts.amazonaws.com" in c for c in rec.commands)
    assert any("immutable IDs" in n for n in rec.notes)
    assert any("id-token: write" in n for n in rec.notes)


def test_github_federated_entra_document() -> None:
    rec = migrate.github_federated_entra(_consumer(None, ["198.51.100.130"], entra=True),
                                         entra_burst.APP_ID)  # fmt: skip
    doc = _docs(rec)["federated-credential.json"]
    assert set(doc) == migrate.FEDERATED_CREDENTIAL_KEYS
    assert doc["issuer"] == "https://token.actions.githubusercontent.com"
    assert doc["audiences"] == ["api://AzureADTokenExchange"]
    assert "*" not in doc["subject"]
    assert rec.commands == [
        f"az ad app federated-credential create --id {entra_burst.APP_ID} "
        "--parameters federated-credential.json"
    ]


def test_roles_anywhere_documents() -> None:
    rec = migrate.roles_anywhere(_consumer(JOB, ["198.51.100.30"]), USER)
    [st] = _check_trust_policy(_docs(rec)["trust-policy.json"])
    assert st["Principal"] == {"Service": "rolesanywhere.amazonaws.com"}
    assert st["Action"] == ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
    [arn] = st["Condition"]["ArnEquals"]["aws:SourceArn"]
    assert arn.startswith(f"arn:aws:rolesanywhere:<region>:{fx.ACCOUNT}:trust-anchor/")
    helper = next(c for c in rec.commands if "credential_process" in c)
    for flag in ("--certificate", "--private-key", "--trust-anchor-arn", "--profile-arn",
                 "--role-arn"):  # fmt: skip
        assert flag in helper


def test_rotate_is_stated_never_silent() -> None:
    rec = recommend(AWS, _consumer(LAPTOP, ["198.51.100.10"]), principal=USER)
    assert rec.documents == {}
    assert "person's machine" in rec.why
    assert any("not a default" in n for n in rec.notes)


def test_the_playbook_carries_one_migration_per_consumer() -> None:
    consumers = [_consumer(GHA, ["198.51.100.130"]), _consumer(LAPTOP, ["198.51.100.10"])]
    ref = build_ref(CredentialKind.AWS_ACCESS_KEY, fx.KEY)
    plan = playbook.build(ref, fx.KEY, principal=USER, consumers=consumers, started_at=T0)
    assert [m.consumer for m in plan.migrations] == [c.id for c in consumers]
    text = playbook.render(plan)
    assert "## Off long-lived secrets" in text
    assert "github-oidc-aws" in text
    assert "never a default" in text


def test_corpus_archetypes_get_the_right_path(tmp_path: Path) -> None:
    generate(7, tmp_path, days=14)
    cut: dict[str, datetime] = {}
    for lb in load_labels(tmp_path):
        first = min(t for t in (lb.start, lb.exposed_at) if t is not None)
        cut[lb.credential] = min(cut.get(lb.credential, first), first)
    from reflex_responder.sense.logs import load_all

    events = [e for f in load_all(log_files(tmp_path)) for e in f.events]
    kinds = {"cloudtrail": AWS, "entra:signIns": ENTRA, "github:audit-log": "github_classic_pat"}
    expected = {
        "ci-key-hosted": Migration.GITHUB_OIDC_AWS,
        "ci-key": Migration.ROLES_ANYWHERE,
        "job": Migration.ROLES_ANYWHERE,
        "bedrock-app": Migration.ROLES_ANYWHERE,
    }
    seen = set()
    for c in json.loads((tmp_path / CREDENTIALS_FILE).read_text("utf-8")):
        if not c["consumers"]:
            continue
        mine = [e for e in events if e.credential_id == c["credential"]]
        for x in find(mine, c["credential"], until=cut.get(c["credential"])):
            rec = recommend(kinds[c["source"]], x, principal=c["principal"])
            assert rec.migration is expected.get(c["archetype"], Migration.ROTATE), c["archetype"]
            seen.add(rec.migration)
            for text in rec.documents.values():
                json.loads(text)
    assert seen == set(Migration) - {Migration.GITHUB_FEDERATED_ENTRA}
