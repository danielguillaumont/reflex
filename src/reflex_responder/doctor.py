"""``reflex doctor``: what can Reflex see, before you need it (BUILD_PLAN sections 3 and 9).

Each check is read-only and answers one question a responder wants settled before an incident:
can Reflex reach this provider, which log sources and licences are there, and does Reflex hold
any write permission it shouldn't (finding RFX-R-007)?
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from reflex_responder.sources.aws import DEFAULT_REGION, AwsSource
from reflex_responder.sources.base import CallError
from reflex_responder.sources.http import HttpSource

# Writes a read-only responder must never be allowed to make. Simulated, never called.
AWS_WRITE_PROBES = (
    "iam:CreateAccessKey",
    "iam:UpdateAccessKey",
    "iam:DeleteUser",
    "iam:PutUserPolicy",
    "iam:AttachRolePolicy",
    "s3:PutObject",
    "ec2:TerminateInstances",
    "cloudtrail:StopLogging",
)
GITHUB_WRITE_SCOPES = {
    "repo",
    "workflow",
    "delete_repo",
    "admin:org",
    "write:org",
    "admin:repo_hook",
    "admin:org_hook",
    "write:packages",
    "admin:public_key",
    "admin:enterprise",
}
GRAPH = "https://graph.microsoft.com/v1.0"
BETA = "https://graph.microsoft.com/beta"
ARM = "https://management.azure.com"
API = "https://api.github.com"


class Status(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


@dataclass
class Check:
    provider: str
    name: str
    status: Status
    detail: str
    finding: str | None = None


def worst(checks: list[Check]) -> Status:
    if any(c.status is Status.FAIL for c in checks):
        return Status.FAIL
    if any(c.status is Status.WARN for c in checks):
        return Status.WARN
    return Status.OK


# -- AWS --------------------------------------------------------------------------------------


def role_arn_from_session(arn: str) -> str:
    """arn:aws:sts::1:assumed-role/Name/session -> arn:aws:iam::1:role/Name."""
    if ":assumed-role/" not in arn:
        return arn
    head, rest = arn.split(":assumed-role/", 1)
    return head.replace(":sts:", ":iam:") + ":role/" + rest.split("/", 1)[0]


def aws_checks(src: AwsSource) -> list[Check]:
    out: list[Check] = []
    try:
        me = src.call("sts", "GetCallerIdentity")
    except CallError as exc:
        return [Check("aws", "identity", Status.FAIL, f"No working AWS credentials ({exc.code}).")]
    arn = role_arn_from_session(str(me["Arn"]))
    out.append(Check("aws", "identity", Status.OK, f"Reflex runs as {arn}."))
    try:
        sim = src.call(
            "iam",
            "SimulatePrincipalPolicy",
            PolicySourceArn=arn,
            ActionNames=list(AWS_WRITE_PROBES),
            ResourceArns=["*"],
        )
        allowed = sorted(
            r["EvalActionName"]
            for r in sim.get("EvaluationResults", [])
            if r.get("EvalDecision") == "allowed"
        )
        if allowed:
            out.append(
                Check(
                    "aws",
                    "responder is read-only",
                    Status.WARN,
                    f"Reflex's identity is allowed to write: {', '.join(allowed)}. Use the "
                    "ReflexReadOnly policy (docs/permissions.md).",
                    finding="RFX-R-007",
                )
            )
        else:
            out.append(
                Check("aws", "responder is read-only", Status.OK, "No write action is allowed.")
            )
    except CallError as exc:
        out.append(
            Check(
                "aws",
                "responder is read-only",
                Status.WARN,
                f"Couldn't simulate Reflex's own policy ({exc.code}), so its permissions are "
                "unknown.",
            )
        )
    try:
        regions = src.call("ec2", "DescribeRegions", region=DEFAULT_REGION)["Regions"]
        out.append(Check("aws", "regions", Status.OK, f"{len(regions)} enabled region(s)."))
    except CallError as exc:
        out.append(
            Check(
                "aws",
                "regions",
                Status.WARN,
                f"Can't list regions ({exc.code}); Trace would cover us-east-1 only.",
            )
        )
    try:
        trails = src.call("cloudtrail", "DescribeTrails", region=DEFAULT_REGION)["trailList"]
        multi = [t for t in trails if t.get("IsMultiRegionTrail")]
        if multi:
            out.append(
                Check(
                    "aws",
                    "CloudTrail trail",
                    Status.OK,
                    f"Multi-region trail: {multi[0].get('Name')}. LookupEvents covers 90 days "
                    "of management events; search the trail for data events and older history.",
                )
            )
        else:
            out.append(
                Check(
                    "aws",
                    "CloudTrail trail",
                    Status.WARN,
                    "No multi-region trail. Event history (90 days, management events only) "
                    "is all Reflex can read.",
                )
            )
    except CallError as exc:
        out.append(
            Check("aws", "CloudTrail trail", Status.WARN, f"Can't describe trails ({exc.code}).")
        )
    try:
        src.call("cloudtrail", "LookupEvents", region=DEFAULT_REGION, MaxResults=1)
        out.append(Check("aws", "CloudTrail LookupEvents", Status.OK, "Readable."))
    except CallError as exc:
        out.append(
            Check(
                "aws",
                "CloudTrail LookupEvents",
                Status.FAIL,
                f"Can't read CloudTrail ({exc.code}); Trace won't work.",
            )
        )
    return out


# -- Entra --------------------------------------------------------------------------------------


def jwt_claims(token: str) -> dict[str, Any]:
    """Read a JWT's claims without verifying it: only to learn Reflex's own object ID."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return dict(json.loads(base64.urlsafe_b64decode(payload)))
    except (IndexError, ValueError):
        return {}


def entra_checks(src: HttpSource, *, self_object_id: str | None) -> list[Check]:
    out: list[Check] = []
    try:
        org = src.get(f"{GRAPH}/organization", {"$select": "id,displayName"}).body or {}
        name = (org.get("value") or [{}])[0].get("displayName", "unknown")
        out.append(Check("entra", "tenant", Status.OK, f"Connected to {name}."))
    except CallError as exc:
        return [Check("entra", "tenant", Status.FAIL, f"Can't read the tenant ({exc.code}).")]
    try:
        src.get(f"{BETA}/auditLogs/signIns", {"$top": "1"})
        out.append(
            Check(
                "entra",
                "sign-in logs",
                Status.OK,
                "Readable. Kept about 30 days; export to a workspace for longer.",
            )
        )
    except CallError as exc:
        out.append(
            Check(
                "entra",
                "sign-in logs",
                Status.WARN,
                f"Not readable ({exc.code}). They need Entra P1 or P2 and AuditLog.Read.All; "
                "without them Trace can't see sign-ins.",
            )
        )
    try:
        src.get(f"{GRAPH}/auditLogs/directoryAudits", {"$top": "1"})
        out.append(Check("entra", "directory audits", Status.OK, "Readable."))
    except CallError as exc:
        out.append(Check("entra", "directory audits", Status.WARN, f"Not readable ({exc.code})."))
    try:
        subs = src.get(f"{ARM}/subscriptions", {"api-version": "2022-12-01"}).body or {}
        n = len(subs.get("value", []))
        status = Status.OK if n else Status.WARN
        out.append(
            Check(
                "entra",
                "Azure subscriptions",
                status,
                f"{n} subscription(s) visible for RBAC and the Activity Log.",
            )
        )
    except CallError as exc:
        out.append(
            Check(
                "entra",
                "Azure subscriptions",
                Status.WARN,
                f"Azure isn't readable ({exc.code}); Azure reach will be unknown.",
            )
        )
    if self_object_id:
        try:
            roles = (
                src.get(f"{GRAPH}/servicePrincipals/{self_object_id}/appRoleAssignments").body or {}
            )
            names = [str(r.get("appRoleId")) for r in roles.get("value", [])]
            writes = _entra_write_roles(src, roles.get("value", []))
            if writes:
                out.append(
                    Check(
                        "entra",
                        "responder is read-only",
                        Status.WARN,
                        f"Reflex's app holds write permissions: {', '.join(writes)}.",
                        finding="RFX-R-007",
                    )
                )
            else:
                out.append(
                    Check(
                        "entra",
                        "responder is read-only",
                        Status.OK,
                        f"{len(names)} application permission(s), none can write.",
                    )
                )
        except CallError as exc:
            out.append(
                Check(
                    "entra",
                    "responder is read-only",
                    Status.WARN,
                    f"Couldn't read Reflex's own permissions ({exc.code}).",
                )
            )
    else:
        out.append(
            Check(
                "entra",
                "responder is read-only",
                Status.WARN,
                "Running as a user, not an app; Reflex can't audit a user's roles here.",
            )
        )
    return out


def _entra_write_roles(src: HttpSource, assignments: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    cache: dict[str, dict[str, str]] = {}
    for a in assignments:
        res = str(a["resourceId"])
        if res not in cache:
            body = (
                src.get(
                    f"{GRAPH}/servicePrincipals/{res}", {"$select": "id,displayName,appRoles"}
                ).body
                or {}
            )
            cache[res] = {str(r["id"]): str(r["value"]) for r in body.get("appRoles", [])}
        name = cache[res].get(str(a["appRoleId"]), "")
        if "write" in name.lower() or name.lower().endswith(".fullcontrol.all"):
            names.append(name)
    return sorted(names)


# -- GitHub -------------------------------------------------------------------------------------


def github_checks(src: HttpSource, org: str) -> list[Check]:
    out: list[Check] = []
    try:
        resp = src.get(f"{API}/user")
    except CallError as exc:
        return [
            Check("github", "identity", Status.FAIL, f"Reflex's token doesn't work ({exc.code}).")
        ]
    login = str((resp.body or {}).get("login"))
    out.append(Check("github", "identity", Status.OK, f"Reflex runs as {login}."))
    scopes = {s.strip() for s in resp.headers.get("x-oauth-scopes", "").split(",") if s.strip()}
    writes = sorted(scopes & GITHUB_WRITE_SCOPES)
    if writes:
        out.append(
            Check(
                "github",
                "responder is read-only",
                Status.WARN,
                f"Reflex's token can write: {', '.join(writes)}. It needs only "
                "read:audit_log and read:org.",
                finding="RFX-R-007",
            )
        )
    else:
        out.append(
            Check(
                "github",
                "responder is read-only",
                Status.OK,
                f"Scopes: {', '.join(sorted(scopes)) or 'none listed (fine-grained)'}.",
            )
        )
    try:
        m = src.get(f"{API}/orgs/{org}/memberships/{login}").body or {}
        role = m.get("role")
        out.append(
            Check(
                "github",
                "org owner",
                Status.OK if role == "admin" else Status.WARN,
                f"Role in {org}: {role}. The audit log and token list need an owner.",
            )
        )
    except CallError as exc:
        out.append(
            Check("github", "org owner", Status.FAIL, f"Not a member of {org} ({exc.code}).")
        )
    try:
        src.get(f"{API}/orgs/{org}/audit-log", {"per_page": "1"})
        out.append(
            Check(
                "github",
                "audit log API",
                Status.OK,
                "Readable. Git events aren't searchable; stream the audit log for them.",
            )
        )
    except CallError as exc:
        out.append(
            Check(
                "github",
                "audit log API",
                Status.WARN,
                f"Not readable ({exc.code}). It needs GitHub Enterprise Cloud; without "
                "it Trace is unknown and --probe gives Identify and Reach only.",
            )
        )
    return out
