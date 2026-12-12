import base64
import json

from reflex_responder.doctor import (
    AWS_WRITE_PROBES,
    Status,
    aws_checks,
    entra_checks,
    github_checks,
    jwt_claims,
    role_arn_from_session,
    worst,
)
from reflex_responder.sources.aws import AwsSource
from reflex_responder.sources.base import Recorded, ResponseStore
from reflex_responder.sources.http import HttpSource, recorded

ROLE = "arn:aws:iam::111111111111:role/ReflexReadOnly"
SESSION = "arn:aws:sts::111111111111:assumed-role/ReflexReadOnly/reflex-RFX-1"


def _aws(allowed: list[str], trail: bool = True) -> ResponseStore:
    def r(service: str, op: str, params: dict[str, object], resp: object) -> Recorded:
        return Recorded("aws", None, "us-east-1", service, op, params, resp)

    return ResponseStore(
        [
            r("sts", "GetCallerIdentity", {}, {"Arn": SESSION, "Account": "111111111111"}),
            r(
                "iam",
                "SimulatePrincipalPolicy",
                {
                    "PolicySourceArn": ROLE,
                    "ActionNames": list(AWS_WRITE_PROBES),
                    "ResourceArns": ["*"],
                },
                {
                    "EvaluationResults": [
                        {
                            "EvalActionName": a,
                            "EvalDecision": "allowed" if a in allowed else "implicitDeny",
                        }
                        for a in AWS_WRITE_PROBES
                    ]
                },
            ),
            r("ec2", "DescribeRegions", {}, {"Regions": [{"RegionName": "us-east-1"}]}),
            r(
                "cloudtrail",
                "DescribeTrails",
                {},
                {"trailList": [{"Name": "org", "IsMultiRegionTrail": True}] if trail else []},
            ),
            r("cloudtrail", "LookupEvents", {"MaxResults": 1}, {"Events": []}),
        ]
    )


def test_session_arn_maps_to_role() -> None:
    assert role_arn_from_session(SESSION) == ROLE


def test_aws_read_only_responder_is_ok() -> None:
    checks = aws_checks(AwsSource(case_id="doctor", replay=_aws([])))
    assert worst(checks) is Status.OK
    assert not any(c.finding for c in checks)


def test_aws_write_capable_responder_raises_r007() -> None:
    checks = aws_checks(AwsSource(case_id="doctor", replay=_aws(["iam:DeleteUser"], trail=False)))
    r007 = [c for c in checks if c.finding == "RFX-R-007"]
    assert len(r007) == 1
    assert "iam:DeleteUser" in r007[0].detail
    assert any(c.name == "CloudTrail trail" and c.status is Status.WARN for c in checks)


def test_github_checks() -> None:
    store = ResponseStore(
        [
            recorded(
                "github",
                "lab",
                "GET",
                "https://api.github.com/user",
                {"login": "sec-bot"},
                headers={"x-oauth-scopes": "read:audit_log, read:org, repo"},
            ),
            recorded(
                "github",
                "lab",
                "GET",
                "https://api.github.com/orgs/lab/memberships/sec-bot",
                {"role": "admin"},
            ),
            recorded(
                "github",
                "lab",
                "GET",
                "https://api.github.com/orgs/lab/audit-log",
                None,
                params={"per_page": "1"},
                status=404,
                error={"Code": "HTTP404", "Message": "Not Found"},
            ),
        ]
    )
    checks = github_checks(HttpSource("github", "doctor", replay=store, account="lab"), "lab")
    by = {c.name: c for c in checks}
    assert by["responder is read-only"].finding == "RFX-R-007"
    assert "repo" in by["responder is read-only"].detail
    assert by["org owner"].status is Status.OK
    assert by["audit log API"].status is Status.WARN
    assert "Enterprise Cloud" in by["audit log API"].detail


def test_entra_checks_flag_missing_license_and_write_roles() -> None:
    g = "https://graph.microsoft.com"
    store = ResponseStore(
        [
            recorded(
                "entra",
                "t",
                "GET",
                f"{g}/v1.0/organization",
                {"value": [{"displayName": "Lab"}]},
                params={"$select": "id,displayName"},
            ),
            recorded(
                "entra",
                "t",
                "GET",
                f"{g}/beta/auditLogs/signIns",
                None,
                params={"$top": "1"},
                status=403,
                error={
                    "Code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
                    "Message": "x",
                },
            ),
            recorded(
                "entra",
                "t",
                "GET",
                f"{g}/v1.0/auditLogs/directoryAudits",
                {"value": []},
                params={"$top": "1"},
            ),
            recorded(
                "entra",
                "t",
                "GET",
                "https://management.azure.com/subscriptions",
                {"value": [{"subscriptionId": "s1"}]},
                params={"api-version": "2022-12-01"},
            ),
            recorded(
                "entra",
                "t",
                "GET",
                f"{g}/v1.0/servicePrincipals/me/appRoleAssignments",
                {
                    "value": [
                        {"resourceId": "graph", "appRoleId": "r1"},
                        {"resourceId": "graph", "appRoleId": "r2"},
                    ]
                },
            ),
            recorded(
                "entra",
                "t",
                "GET",
                f"{g}/v1.0/servicePrincipals/graph",
                {
                    "appRoles": [
                        {"id": "r1", "value": "AuditLog.Read.All"},
                        {"id": "r2", "value": "Application.ReadWrite.All"},
                    ]
                },
                params={"$select": "id,displayName,appRoles"},
            ),
        ]
    )
    checks = entra_checks(
        HttpSource("entra", "doctor", replay=store, account="t"), self_object_id="me"
    )
    by = {c.name: c for c in checks}
    assert by["tenant"].status is Status.OK
    assert by["sign-in logs"].status is Status.WARN
    assert "P1 or P2" in by["sign-in logs"].detail
    assert by["responder is read-only"].finding == "RFX-R-007"
    assert "Application.ReadWrite.All" in by["responder is read-only"].detail


def test_jwt_claims_reads_without_verifying() -> None:
    body = base64.urlsafe_b64encode(json.dumps({"oid": "x", "idtyp": "app"}).encode()).decode()
    assert jwt_claims(f"h.{body.rstrip('=')}.s") == {"oid": "x", "idtyp": "app"}
    assert jwt_claims("garbage") == {}
