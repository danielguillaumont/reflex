"""Raw log records in the shapes Sense reads: CloudTrail, Entra sign-ins, GitHub audit log."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

ACCOUNT = "111111111111"


def ct_time(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def user_identity(key: str, name: str) -> dict[str, Any]:
    return {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "userName": name,
        "accessKeyId": key,
        "accountId": ACCOUNT,
    }


def session_identity(key: str, role: str, session: str) -> dict[str, Any]:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
        "accessKeyId": key,
        "accountId": ACCOUNT,
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}"}
        },
    }


@dataclass
class Logs:
    """Everything one corpus writes, in the order it was made. IDs are counters, so the same
    seed always gives the same bytes."""

    seed: int
    n: int = 0
    cloudtrail: list[dict[str, Any]] = field(default_factory=list)
    signins: list[dict[str, Any]] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)
    directory: list[dict[str, Any]] = field(default_factory=list)  # Entra directory audits

    def _id(self) -> str:
        self.n += 1
        return f"{self.seed:08x}-0000-4000-8000-{self.n:012x}"

    def aws(
        self,
        t: datetime,
        identity: dict[str, Any],
        source: str,
        name: str,
        ip: str,
        ua: str,
        *,
        region: str = "us-east-1",
        error: str | None = None,
        request: dict[str, Any] | None = None,
        response: dict[str, Any] | None = None,
    ) -> str:
        """One CloudTrail management event; returns its raw_ref as Sense will see it."""
        eid = self._id()
        r: dict[str, Any] = {
            "eventVersion": "1.11",
            "eventTime": ct_time(t),
            "eventSource": f"{source}.amazonaws.com",
            "eventName": name,
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userAgent": ua,
            "eventID": eid,
            "eventType": "AwsApiCall",
            "recipientAccountId": ACCOUNT,
            "userIdentity": identity,
            "requestParameters": request,
            "responseElements": response,
        }
        if error:
            r["errorCode"] = error
            r["errorMessage"] = "synthetic"
        self.cloudtrail.append(r)
        return f"cloudtrail:{region}:{eid}"

    def signin(
        self, t: datetime, app_id: str, app_name: str, key_id: str, ip: str, *, error: int = 0
    ) -> str:
        sid = self._id()
        self.signins.append(
            {
                "id": sid,
                "createdDateTime": ct_time(t),
                "appId": app_id,
                "appDisplayName": app_name,
                "servicePrincipalCredentialKeyId": key_id,
                "ipAddress": ip,
                "resourceDisplayName": "Microsoft Graph",
                "signInEventTypes": ["servicePrincipal"],
                "status": {"errorCode": error},
            }
        )
        return f"signin:{sid}"

    def github(
        self,
        t: datetime,
        hashed_token: str,
        actor: str,
        action: str,
        ip: str,
        ua: str,
        repo: str,
        *,
        extra: dict[str, Any] | None = None,
    ) -> str:
        did = self._id()
        self.audit.append(
            {
                "@timestamp": int(t.timestamp() * 1000),
                "_document_id": did,
                "action": action,
                "actor": actor,
                "actor_ip": ip,
                "user_agent": ua,
                "hashed_token": hashed_token,
                "org": "reflex-lab",
                "repo": repo,
                **(extra or {}),
            }
        )
        return f"audit:{did}"

    def entra_credential_added(
        self, t: datetime, app_id: str, app_name: str, key_id: str, ip: str
    ) -> str:
        """An app adds a client secret to itself: one Graph directoryAudit record. Field names
        follow the Graph directoryAudit resource; TODO(verify) the KeyDescription format."""
        aid = self._id()
        self.directory.append(
            {
                "id": aid,
                "category": "ApplicationManagement",
                "activityDateTime": ct_time(t),
                "activityDisplayName": (
                    "Update application \u2013 Certificates and secrets management "
                ),
                "operationType": "Update",
                "result": "success",
                "initiatedBy": {"app": {"appId": app_id, "displayName": app_name, "ipAddress": ip}},
                "targetResources": [
                    {
                        "id": aid,
                        "displayName": app_name,
                        "type": "Application",
                        "modifiedProperties": [
                            {
                                "displayName": "KeyDescription",
                                "oldValue": "[]",
                                "newValue": f'["[KeyIdentifier={key_id},KeyType=Password,'
                                'KeyUsage=Verify,DisplayName=]"]',
                            }
                        ],
                    }
                ],
            }
        )
        return f"directory:{aid}"
