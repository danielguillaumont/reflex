"""The Burst, synthetic Entra edition (BUILD_PLAN section 11.2).

App ``legacy-sync-app`` has a client secret that leaks at 10:02. Before the leak it signs in
daily from its usual network. After the leak it signs in from a new network, lists resource
groups, fails to grant itself a role, and adds a new client secret to its own app (the child).

All IDs are fake GUIDs; IPs are documentation ranges. Response shapes follow Microsoft Graph
and Azure Resource Manager documentation; field names marked TODO(verify) in the provider are
assumed here as documented.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.gate import GROUND_TRUTH_FILE
from reflex_responder.intake import CredentialKind, build_ref
from reflex_responder.providers.entra import (
    ACTIVITY_LOG_VERSION,
    APP_SELECT,
    ARM,
    BETA,
    GRAPH,
    RESOURCE_GRAPH,
    RESOURCE_GRAPH_VERSION,
    kv_query,
    odata_time,
    rbac_query,
)
from reflex_responder.sources.base import Recorded, ResponseStore
from reflex_responder.sources.http import recorded
from tests import fakes


def _guid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012x}"


TENANT = _guid(0xA0)
APP_ID = _guid(0xA1)  # application (client) ID
APP_OBJECT = _guid(0xA2)
SP_ID = _guid(0xA3)
KEY_ID = _guid(0xA4)
OTHER_KEY = _guid(0xA5)
GRAPH_SP = _guid(0xB1)
ROLE_USER_READ = _guid(0xB2)
ROLE_APP_OWNEDBY = _guid(0xB3)
SUB = _guid(0xC1)
NEW_KEY = _guid(0xA6)
SECRET = fakes.entra_secret(seed=7)
REF = build_ref(CredentialKind.ENTRA_CLIENT_SECRET, SECRET)
HOME, ATTACKER = "198.51.100.30", "203.0.113.88"

NOW = datetime(2026, 12, 11, 10, 40, tzinfo=UTC)
LEAK = datetime(2026, 12, 11, 10, 2, tzinfo=UTC)
WINDOW_START = NOW - timedelta(days=90)

META: dict[str, Any] = {
    "case_id": "RFX-20261211-0e0e",
    "now": NOW.isoformat(),
    "leaked_at": LEAK.isoformat(),
    "since": "90d",
    "synthetic": True,
    "tenant": TENANT,
    "credential": {
        "kind": "entra_client_secret",
        "fingerprint": REF.fingerprint,
        "display": REF.display,
        "hint": REF.hint,
    },
}


def _r(method: str, url: str, body: Any, **kw: Any) -> Recorded:
    return recorded("entra", TENANT, method, url, body, **kw)


def _app(app_id: str, obj: str, name: str, creds: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": obj,
        "appId": app_id,
        "displayName": name,
        "createdDateTime": "2024-03-01T09:00:00Z",
        "passwordCredentials": creds,
    }


def _secret(key_id: str, hint: str) -> dict[str, Any]:
    return {
        "keyId": key_id,
        "hint": hint,
        "displayName": "sync",
        "startDateTime": "2025-06-01T00:00:00Z",
        "endDateTime": "2027-06-01T00:00:00Z",
    }


def _signin(n: int, t: datetime, ip: str, key: str, code: int = 0) -> dict[str, Any]:
    return {
        "id": _guid(0x1000 + n),
        "createdDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "appId": APP_ID,
        "ipAddress": ip,
        "resourceDisplayName": "Microsoft Graph",
        "servicePrincipalCredentialKeyId": key,
        "status": {"errorCode": code},
    }


def signins() -> list[dict[str, Any]]:
    rows = [
        _signin(d, datetime(2026, 12, 11, 6, 0, tzinfo=UTC) - timedelta(days=d), HOME, KEY_ID)
        for d in range(1, 6)
    ]
    rows += [
        _signin(10, datetime(2026, 12, 11, 10, 6, 0, tzinfo=UTC), ATTACKER, KEY_ID),
        _signin(11, datetime(2026, 12, 11, 10, 6, 40, tzinfo=UTC), ATTACKER, KEY_ID),
        # Another secret of the same app, from CI: must not be blamed on the leaked one.
        _signin(12, datetime(2026, 12, 11, 10, 7, 0, tzinfo=UTC), HOME, OTHER_KEY),
    ]
    return rows


AUDITS = [
    {
        "id": "Directory_0001",
        "activityDateTime": "2026-12-11T10:07:30Z",
        "activityDisplayName": "Add owner to application",
        "result": "failure",
        "targetResources": [{"id": APP_OBJECT, "displayName": "legacy-sync-app"}],
    },
    {
        "id": "Directory_0002",
        "activityDateTime": "2026-12-11T10:08:10Z",
        "activityDisplayName": "Update application – Certificates and secrets management",
        "result": "success",
        "targetResources": [{"id": APP_OBJECT, "displayName": "legacy-sync-app"}],
    },
]

ACTIVITY = [
    {
        "eventDataId": "act-1",
        "eventTimestamp": "2026-12-11T10:09:00Z",
        "operationName": {"value": "Microsoft.Resources/subscriptions/resourceGroups/read"},
        "status": {"value": "Succeeded"},
        "resourceId": f"/subscriptions/{SUB}/resourceGroups/lab-rg",
        "httpRequest": {"clientIpAddress": ATTACKER},
        "caller": APP_ID,
        "claims": {"appid": APP_ID},
    },
    {
        "eventDataId": "act-2",
        "eventTimestamp": "2026-12-11T10:09:20Z",
        "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
        "status": {"value": "Started"},
        "resourceId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/x",
        "httpRequest": {"clientIpAddress": ATTACKER},
        "caller": APP_ID,
        "claims": {"appid": APP_ID},
    },
    {
        "eventDataId": "act-3",
        "eventTimestamp": "2026-12-11T10:09:21Z",
        "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
        "status": {"value": "Failed"},
        "resourceId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/x",
        "httpRequest": {"clientIpAddress": ATTACKER},
        "caller": APP_ID,
        "claims": {"appid": APP_ID},
    },
    {
        # Someone else's change in the same subscription: the Activity Log can't be filtered by
        # caller, so Reflex must drop this row itself.
        "eventDataId": "act-other",
        "eventTimestamp": "2026-12-11T10:09:30Z",
        "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
        "status": {"value": "Succeeded"},
        "resourceId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/y",
        "httpRequest": {"clientIpAddress": "198.51.100.7"},
        "caller": "ops-admin@example.com",
        "claims": {"appid": "00000000-0000-0000-0000-00000000c11e"},
    },
]


def ground_truth() -> list[dict[str, Any]]:
    def line(t: str, action: str, result: str, creates: Any = None) -> dict[str, Any]:
        return {
            "time": t,
            "credential": KEY_ID,
            "action": action,
            "region": None,
            "result": result,
            "management": True,
            "creates": creates,
        }

    return [
        line("2026-12-11T10:06:00+00:00", "entra:ServicePrincipalSignIn", "success"),
        line("2026-12-11T10:06:40+00:00", "entra:ServicePrincipalSignIn", "success"),
        line("2026-12-11T10:07:30+00:00", "entra:Add owner to application", "error"),
        line(
            "2026-12-11T10:08:10+00:00",
            "entra:Update application – Certificates and secrets management",
            "success",
            {"kind": "app_credential", "id": "legacy-sync-app"},
        ),
        line(
            "2026-12-11T10:09:00+00:00",
            "azure:Microsoft.Resources/subscriptions/resourceGroups/read",
            "success",
        ),
        line(
            "2026-12-11T10:09:21+00:00",
            "azure:Microsoft.Authorization/roleAssignments/write",
            "error",
        ),
    ]


def calls() -> list[Recorded]:
    hint = str(REF.hint)
    start = odata_time(WINDOW_START)
    rbac_rows = [
        {
            "scope": f"/subscriptions/{SUB}/resourceGroups/lab-rg",
            "roleName": "Reader",
            "subscriptionId": SUB,
        },
        {
            "scope": f"/subscriptions/{SUB}/resourceGroups/lab-rg/providers/"
            "Microsoft.KeyVault/vaults/lab-kv",
            "roleName": "Key Vault Secrets User",
            "subscriptionId": SUB,
        },
    ]
    return [
        # Identify: page through applications (no --app-id), two pages.
        _r(
            "GET",
            f"{GRAPH}/applications",
            {
                "value": [
                    _app(_guid(0xD1), _guid(0xD2), "hr-portal", [_secret(_guid(0xD3), "zz9")])
                ],
                "@odata.nextLink": f"{GRAPH}/applications?$skiptoken=page2",
            },
            params={"$select": APP_SELECT, "$top": "999"},
        ),
        _r(
            "GET",
            f"{GRAPH}/applications?$skiptoken=page2",
            {
                "value": [
                    _app(
                        APP_ID,
                        APP_OBJECT,
                        "legacy-sync-app",
                        [_secret(KEY_ID, hint), _secret(OTHER_KEY, "ci~")],
                    )
                ]
            },
        ),
        _r(
            "GET",
            f"{GRAPH}/servicePrincipals(appId='{APP_ID}')",
            {
                "id": SP_ID,
                "appId": APP_ID,
                "displayName": "legacy-sync-app",
                "accountEnabled": True,
            },
            params={"$select": "id,appId,displayName,accountEnabled"},
        ),
        _r(
            "GET",
            f"{GRAPH}/applications/{APP_OBJECT}/owners",
            {
                "value": [
                    {
                        "id": _guid(0xE1),
                        "displayName": "Platform Team",
                        "userPrincipalName": "platform-team@contoso.example",
                    }
                ]
            },
            params={"$select": "id,displayName,userPrincipalName"},
        ),
        # Reach.
        _r(
            "GET",
            f"{GRAPH}/servicePrincipals/{SP_ID}/appRoleAssignments",
            {
                "value": [
                    {
                        "resourceId": GRAPH_SP,
                        "appRoleId": ROLE_USER_READ,
                        "resourceDisplayName": "Microsoft Graph",
                    },
                    {
                        "resourceId": GRAPH_SP,
                        "appRoleId": ROLE_APP_OWNEDBY,
                        "resourceDisplayName": "Microsoft Graph",
                    },
                ]
            },
        ),
        _r(
            "GET",
            f"{GRAPH}/servicePrincipals/{GRAPH_SP}",
            {
                "id": GRAPH_SP,
                "displayName": "Microsoft Graph",
                "appRoles": [
                    {"id": ROLE_USER_READ, "value": "User.Read.All"},
                    {"id": ROLE_APP_OWNEDBY, "value": "Application.ReadWrite.OwnedBy"},
                ],
            },
            params={"$select": "id,displayName,appRoles"},
        ),
        _r(
            "GET",
            f"{GRAPH}/roleManagement/directory/roleAssignments",
            {"value": []},
            params={"$filter": f"principalId eq '{SP_ID}'", "$expand": "roleDefinition"},
        ),
        _r(
            "GET",
            f"{GRAPH}/roleManagement/directory/roleEligibilitySchedules",
            {"value": []},
            params={"$filter": f"principalId eq '{SP_ID}'", "$expand": "roleDefinition"},
        ),
        _rg(rbac_query(SP_ID), rbac_rows),
        _rg(kv_query(SP_ID), []),
        _r(
            "GET",
            f"{GRAPH}/servicePrincipals/{SP_ID}/ownedObjects",
            {
                "value": [
                    {
                        "@odata.type": "#microsoft.graph.application",
                        "id": APP_OBJECT,
                        "appId": APP_ID,
                        "displayName": "legacy-sync-app",
                    }
                ]
            },
            params={"$select": "id,displayName,appId"},
        ),
        # Trace.
        _r(
            "GET",
            f"{BETA}/auditLogs/signIns",
            {"value": signins()},
            params={
                "$filter": f"appId eq '{APP_ID}' and createdDateTime ge {start} and "
                "signInEventTypes/any(t: t eq 'servicePrincipal')",
                "$top": "999",
            },
        ),
        _r(
            "GET",
            f"{GRAPH}/auditLogs/directoryAudits",
            {"value": AUDITS},
            params={
                "$filter": f"initiatedBy/app/appId eq '{APP_ID}' and activityDateTime ge {start}",
                "$top": "999",
            },
        ),
        _r(
            "GET",
            f"{ARM}/subscriptions/{SUB}/providers/Microsoft.Insights/eventtypes/management/values",
            {"value": ACTIVITY},
            params={
                "api-version": ACTIVITY_LOG_VERSION,
                "$filter": f"eventTimestamp ge '{start}' and eventTimestamp le '{odata_time(NOW)}'",
            },
        ),
    ]


def _rg(query: str, rows: list[dict[str, Any]]) -> Recorded:
    return _r(
        "POST",
        RESOURCE_GRAPH,
        {"data": rows},
        params={"api-version": RESOURCE_GRAPH_VERSION},
        request_body={"query": query},
    )


def store() -> ResponseStore:
    return ResponseStore(calls())


def write(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps(META, indent=2) + "\n", encoding="utf-8")
    store().save(folder)
    lines = [json.dumps(a, sort_keys=True, ensure_ascii=False) for a in ground_truth()]
    (folder / GROUND_TRUTH_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder
