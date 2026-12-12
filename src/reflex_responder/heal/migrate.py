"""Short-lived migration: for each consumer, the replacement that removes the long-lived secret
(BUILD_PLAN 20.1 goal 3, 20.5). Checked against vendor docs on 2026-12-12.

Reflex creates none of it. It prints the configuration and the commands; a human applies them.
The rules are deliberately plain:
- **GitHub Actions** (the agent says ``ci/github-actions``, or every network it used is one the
  policy names with "GitHub" in it) using an AWS key gets GitHub's OIDC provider and a role;
  using an Entra secret, a federated identity credential. Entra sign-ins carry no user agent,
  so for Entra only the policy's network names can tell.
- **A server** (an AWS key used by a non-desktop tool from one address, or from addresses used
  one after another) gets IAM Roles Anywhere. If the host runs in AWS, an instance or task
  role is better; logs can't tell.
- **Everything else** gets "keep a long-lived secret, rotate it on a schedule", with the reason.
  That is a recommendation, never a silent default.

Logs never name the repository, branch or environment behind a GitHub Actions run, so the
subject is a placeholder to fill in."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from reflex_responder.heal.consumers import Consumer

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_PROVIDER_HOST = "token.actions.githubusercontent.com"
STS_AUDIENCE = "sts.amazonaws.com"
ENTRA_AUDIENCE = "api://AzureADTokenExchange"
GITHUB_MARKER = "ci/github-actions"  # TODO(verify): which tools add this to their user agent
DESKTOP_MARKERS = ("Windows/", "Darwin/", "macOS/", "exe/")
ROTATE_DAYS = 90

# Subjects. Repositories created after 2026-07-15, or opted in, use immutable IDs.
SUBJECT_BRANCH = "repo:<org>/<repo>:ref:refs/heads/<branch>"
SUBJECT_IMMUTABLE = "repo:<org>@<org-id>/<repo>@<repo-id>:ref:refs/heads/<branch>"

# Documented keys, for the test that every JSON document uses only these.
TRUST_POLICY_KEYS = frozenset({"Version", "Statement"})
STATEMENT_KEYS = frozenset({"Effect", "Principal", "Action", "Condition"})
FEDERATED_CREDENTIAL_KEYS = frozenset({"name", "issuer", "subject", "description", "audiences"})


class Migration(StrEnum):
    GITHUB_OIDC_AWS = "github-oidc-aws"
    GITHUB_FEDERATED_ENTRA = "github-federated-entra"
    ROLES_ANYWHERE = "roles-anywhere"
    ROTATE = "rotate-on-a-schedule"


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consumer: str = Field(description="The consumer's ID")
    migration: Migration
    why: str
    documents: dict[str, str] = Field(
        default_factory=dict, description="File name -> JSON text, ready to save and use"
    )
    commands: list[str] = Field(default_factory=list, description="What a human runs")
    notes: list[str] = Field(default_factory=list)


def _account(principal: str | None) -> str:
    parts = (principal or "").split(":")
    return parts[4] if len(parts) > 4 and parts[4] else "<account-id>"


def _dump(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2) + "\n"


def is_github_actions(c: Consumer) -> bool:
    if any(GITHUB_MARKER in a for a in c.agents):
        return True
    named = [n for n in c.networks if n not in c.addresses]
    return (
        bool(named) and len(named) == len(c.networks) and all("github" in n.lower() for n in named)
    )


def is_desktop(c: Consumer) -> bool:
    return any(m in a for a in c.agents for m in DESKTOP_MARKERS)


def is_server(c: Consumer) -> bool:
    one_host = len(c.addresses) == 1 or c.sequential
    return c.by == "agent" and one_host and bool(c.agents) and not is_desktop(c)


def recommend(
    kind: str, c: Consumer, *, principal: str | None, app_id: str | None = None
) -> Recommendation:
    if kind == "aws_access_key" and is_github_actions(c):
        return github_oidc_aws(c, principal)
    if kind == "entra_client_secret" and is_github_actions(c):
        return github_federated_entra(c, app_id)
    if kind == "aws_access_key" and is_server(c):
        return roles_anywhere(c, principal)
    return rotate(kind, c)


def github_oidc_aws(c: Consumer, principal: str | None) -> Recommendation:
    account = _account(principal)
    provider = f"arn:aws:iam::{account}:oidc-provider/{GITHUB_PROVIDER_HOST}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": provider},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        f"{GITHUB_PROVIDER_HOST}:aud": STS_AUDIENCE,
                        f"{GITHUB_PROVIDER_HOST}:sub": SUBJECT_BRANCH,
                    }
                },
            }
        ],
    }
    user = (principal or "").rsplit("/", 1)[-1] if principal and ":user/" in principal else "<user>"
    return Recommendation(
        consumer=c.id,
        migration=Migration.GITHUB_OIDC_AWS,
        why=f"{c.key} runs in GitHub Actions, which can get short-lived AWS credentials by OIDC",
        documents={"trust-policy.json": _dump(trust)},
        commands=[
            "aws iam create-open-id-connect-provider "
            f"--url {GITHUB_ISSUER} --client-id-list {STS_AUDIENCE}",
            "aws iam create-role --role-name <role-name> "
            "--assume-role-policy-document file://trust-policy.json",
            f"aws iam list-attached-user-policies --user-name {user}",
            f"aws iam list-user-policies --user-name {user}",
        ],
        notes=[
            "Create the OIDC provider once per account. IAM fetches the thumbprint itself.",
            "Give the role only what the key's user needed: the last two commands list it.",
            f"Fill in the subject. Repositories created after 2026-07-15, or opted in, use "
            f"immutable IDs: {SUBJECT_IMMUTABLE}. For a deployment environment, use "
            "repo:<org>/<repo>:environment:<name>. Logs can't tell which applies.",
            "In the workflow: `permissions: id-token: write`, then "
            "aws-actions/configure-aws-credentials pinned to a release's commit SHA, with "
            "`role-to-assume` and `aws-region`.",
            "Then delete the old key: it is the playbook's delete step.",
        ],
    )


def github_federated_entra(c: Consumer, app_id: str | None) -> Recommendation:
    # Graph documents the issuer as matching the token's `iss` exactly. The az reference's
    # example ends in "/". TODO(verify): which form Entra accepts for GitHub's tokens.
    credential = {
        "name": "github-actions-<repo>-<branch>",
        "issuer": GITHUB_ISSUER,
        "subject": SUBJECT_BRANCH,
        "description": "GitHub Actions, replacing a client secret",
        "audiences": [ENTRA_AUDIENCE],
    }
    app = app_id or "<app-id>"
    return Recommendation(
        consumer=c.id,
        migration=Migration.GITHUB_FEDERATED_ENTRA,
        why=f"{c.key} runs in GitHub Actions, which can sign in to Entra without a secret",
        documents={"federated-credential.json": _dump(credential)},
        commands=[
            f"az ad app federated-credential create --id {app} "
            "--parameters federated-credential.json"
        ],
        notes=[
            "Fill in the subject: no wildcards. An application holds 20 at most.",
            "A wrong subject is accepted at creation and only fails at sign-in: run the "
            "workflow once before deleting the old secret.",
            f"Immutable-ID repositories use {SUBJECT_IMMUTABLE}.",
        ],
    )


def roles_anywhere(c: Consumer, principal: str | None) -> Recommendation:
    account = _account(principal)
    anchor = f"arn:aws:rolesanywhere:<region>:{account}:trust-anchor/<trust-anchor-id>"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "rolesanywhere.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
                "Condition": {"ArnEquals": {"aws:SourceArn": [anchor]}},
            }
        ],
    }
    where = c.addresses[-1] if c.addresses else "its host"
    if c.sequential:
        where = f"it moved between {', '.join(c.addresses)}"
    return Recommendation(
        consumer=c.id,
        migration=Migration.ROLES_ANYWHERE,
        why=(
            f"{c.key} runs on one host ({where}). With an X.509 certificate, IAM Roles Anywhere "
            "gives it short-lived credentials instead of a key"
        ),
        documents={"trust-policy.json": _dump(trust)},
        commands=[
            "aws rolesanywhere create-trust-anchor --name <name> --source "
            "'sourceType=CERTIFICATE_BUNDLE,sourceData={x509CertificateData=<CA PEM>}' "
            "--enabled",
            "aws iam create-role --role-name <role-name> "
            "--assume-role-policy-document file://trust-policy.json",
            "aws rolesanywhere create-profile --name <name> "
            f"--role-arns arn:aws:iam::{account}:role/<role-name> --enabled",
            "On the host, in ~/.aws/config:\n"
            "[profile <name>]\n"
            "credential_process = aws_signing_helper credential-process "
            "--certificate <cert.pem> --private-key <key.pem> "
            "--trust-anchor-arn <trust-anchor-arn> --profile-arn <profile-arn> "
            "--role-arn <role-arn>",
        ],
        notes=[
            "Use the trust anchor's ARN with its ID, not an alias: aws:SourceArn is the "
            "canonical ARN.",
            "If this host runs in AWS, use an instance or task role instead. Logs don't say.",
            "A certificate authority you already run, or AWS Private CA, issues the host's "
            "certificate.",
        ],
    )


def rotate(kind: str, c: Consumer) -> Recommendation:
    if kind.startswith("github_"):
        why = "Reflex has no short-lived path for GitHub tokens in v0.5"
    elif c.by == "resource":
        why = "Entra sign-ins don't say what runs the app, so Reflex can't tell which path fits"
    elif is_desktop(c):
        why = f"{c.key} looks like a person's machine"
    elif len(c.addresses) > 1:
        why = f"{c.key} runs from {len(c.addresses)} addresses, such as a vendor's egress"
    else:
        why = f"Reflex can't tell what runs {c.key}"
    return Recommendation(
        consumer=c.id,
        migration=Migration.ROTATE,
        why=why,
        notes=[
            f"Recommendation: keep a long-lived secret and rotate it every {ROTATE_DAYS} days "
            "or sooner, with this playbook. This is a choice to make, not a default.",
        ],
    )
