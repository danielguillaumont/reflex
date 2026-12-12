"""Entra ID provider: application client secrets (BUILD_PLAN section 7.3).

Identify without the secret (its first three characters are the hint Entra stores), Reach
through app roles, directory roles, Azure RBAC and owned objects, Trace through service
principal sign-ins, directory audits and the Azure Activity Log.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from reflex_responder.catalogs import entra as catalog
from reflex_responder.intake import CredentialKind, CredentialRef
from reflex_responder.models import (
    Child,
    Event,
    Grade,
    Grant,
    Identity,
    Result,
    SourceCoverage,
)
from reflex_responder.providers.base import Ctx
from reflex_responder.sources.base import CallError
from reflex_responder.sources.http import HttpSource

GRAPH = "https://graph.microsoft.com/v1.0"
BETA = "https://graph.microsoft.com/beta"
ARM = "https://management.azure.com"
RESOURCE_GRAPH = f"{ARM}/providers/Microsoft.ResourceGraph/resources"
RESOURCE_GRAPH_VERSION = "2024-04-01"  # latest GA, checked 2026-12-11
ACTIVITY_LOG_VERSION = "2015-04-01"
LOG_ANALYTICS = "https://api.loganalytics.azure.com/v1/workspaces"
APP_SELECT = "id,appId,displayName,passwordCredentials,createdDateTime"
# Sign-in error codes that mean "the secret was refused" rather than some other failure.
BAD_SECRET_CODES = {7000215, 7000222, 700027}
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention
SIGNIN_RETENTION_NOTE = (
    "Entra keeps sign-in and audit logs for 30 days with P1 or P2 and 7 days on Free; "
    "older activity is unknown unless the logs are exported to a workspace."
)
# Activity Log $filter allows only eventTimestamp plus one of resourceGroupName, resourceUri,
# resourceProvider or correlationId ("No other syntax is allowed"), so the caller is matched
# here. https://learn.microsoft.com/en-us/rest/api/monitor/activity-logs/list
PIM_ROLE_PREFIXES = ("add eligible member to role", "add member to role")


def audit_name(value: str) -> str:
    """Normalise an activityDisplayName: Microsoft's docs use a hyphen where real logs have an
    en dash (U+2013) and a trailing space."""
    return " ".join(value.replace("\u2013", "-").lower().split())


def audit_kind(name: str, catalog_names: dict[str, str]) -> str | None:
    """Child kind for an audit activity. PIM logs role assignments under longer names such as
    "Add eligible member to role in PIM completed (permanent)"."""
    key = audit_name(name)
    known = {audit_name(k): v for k, v in catalog_names.items()}
    if key in known:
        return known[key]
    for prefix in PIM_ROLE_PREFIXES:
        if key.startswith(prefix + " "):
            return known.get(prefix)
    return None


def activity_by(row: dict[str, Any], app_id: str, sp_id: str | None) -> bool:
    """Whether an Activity Log row was made by this app. TODO(verify): the docs don't say if
    `caller` holds the app ID or the service principal object ID, so accept either, or the
    token's appid claim."""
    ids = {app_id.lower(), (sp_id or "").lower()} - {""}
    caller = str(row.get("caller") or "").lower()
    claims = row.get("claims") or {}
    return caller in ids or str(claims.get("appid") or "").lower() == app_id.lower()


def parse_time(value: Any) -> datetime:
    t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def odata_time(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def scope_is_subscription_or_higher(scope: str) -> bool:
    s = scope.rstrip("/").lower()
    return (
        s in {"", "/"}
        or s.startswith("/providers/microsoft.management/managementgroups/")
        or (s.startswith("/subscriptions/") and s.count("/") == 2)
    )


class EntraProvider:
    name = "entra"

    def __init__(self, source: HttpSource, *, workspace_id: str | None = None) -> None:
        self.src = source
        self.workspace_id = workspace_id
        self.app: dict[str, Any] = {}
        self.sp: dict[str, Any] = {}
        self.key_id: str | None = None
        self.subscriptions: set[str] = set()
        self.raw_audits: list[dict[str, Any]] = []
        self.raw_activity: list[dict[str, Any]] = []

    def matches(self, ref: CredentialRef) -> bool:
        return ref.kind is CredentialKind.ENTRA_CLIENT_SECRET

    # -- helpers ------------------------------------------------------------------------

    def _pages(self, url: str, params: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        resp = self.src.get(url, params)
        while True:
            body = resp.body or {}
            yield from body.get("value", [])
            nxt = body.get("@odata.nextLink")
            if not nxt:
                return
            resp = self.src.get(str(nxt))

    def _tenant(self) -> str:
        return self.src.account or "unknown tenant"

    # -- Identify -----------------------------------------------------------------------

    def identify(self, ref: CredentialRef, ctx: Ctx) -> Identity | None:
        hint = ref.hint
        if not hint:
            ctx.notes.append("The secret has no hint to match, so the app can't be found.")
            return None
        try:
            if ref.app_id:
                app = self.src.get(
                    f"{GRAPH}/applications(appId='{ref.app_id}')", {"$select": APP_SELECT}
                ).body
                candidates = [app] if _matching(app, hint) else []
            else:
                candidates = [
                    a
                    for a in self._pages(
                        f"{GRAPH}/applications", {"$select": APP_SELECT, "$top": "999"}
                    )
                    if _matching(a, hint)
                ]
        except CallError as exc:
            ctx.notes.append(f"Couldn't read applications ({exc.code}).")
            return None
        if not candidates:
            ctx.notes.append(
                f"No application in tenant {self._tenant()} has a secret starting {hint}. "
                "It may belong to another tenant, or it was already removed."
            )
            return None
        if len(candidates) > 1:
            names = ", ".join(f"{a['displayName']} ({a['appId']})" for a in candidates)
            ctx.notes.append(
                f"Several apps have a secret starting {hint}: {names}. Run again with --app-id."
            )
            return None
        self.app = candidates[0]
        secrets = _matching(self.app, hint)
        secret = secrets[0] if len(secrets) == 1 else None
        if secret is None:
            ctx.notes.append(
                f"{self.app['displayName']} has {len(secrets)} secrets starting {hint}; Reflex "
                "can't tell which one leaked, so it treats them all as suspect."
            )
        else:
            self.key_id = str(secret["keyId"])
        try:
            self.sp = self.src.get(
                f"{GRAPH}/servicePrincipals(appId='{self.app['appId']}')",
                {"$select": "id,appId,displayName,accountEnabled"},
            ).body
        except CallError as exc:
            ctx.notes.append(f"The app has no service principal in this tenant ({exc.code}).")
            self.sp = {}
        owners: list[str] = []
        try:
            owners = [
                str(o.get("userPrincipalName") or o.get("displayName") or o.get("id"))
                for o in self._pages(
                    f"{GRAPH}/applications/{self.app['id']}/owners",
                    {"$select": "id,displayName,userPrincipalName"},
                )
            ]
        except CallError as exc:
            ctx.notes.append(f"Couldn't read the app's owners ({exc.code}).")
        end = parse_time(secret["endDateTime"]) if secret and secret.get("endDateTime") else None
        if end is not None and end < ctx.now:
            status = "expired"
        elif self.sp and self.sp.get("accountEnabled") is False:
            status = "inactive"
        else:
            status = "active"
        return Identity(
            provider="entra",
            account=self._tenant(),
            principal_id=str(self.sp.get("id") or self.app["id"]),
            principal_name=str(self.app["displayName"]),
            principal_type="Entra application",
            owners=owners,
            status=status,
            created_at=parse_time(self.app["createdDateTime"])
            if self.app.get("createdDateTime")
            else None,
            credential_id=self.key_id,
            credential_created_at=parse_time(secret["startDateTime"])
            if secret and secret.get("startDateTime")
            else None,
            credential_expires_at=end,
        )

    # -- Reach --------------------------------------------------------------------------

    def reach(self, ident: Identity, ctx: Ctx) -> list[Grant]:
        if not self.sp:
            return []
        sp_id = str(self.sp["id"])
        grants: list[Grant] = []
        grants += self._app_roles(sp_id, ctx)
        grants += self._directory_roles(sp_id, ctx)
        grants += self._azure_rbac(sp_id, ctx)
        grants += self._owned_objects(sp_id, ctx)
        return grants

    def _app_roles(self, sp_id: str, ctx: Ctx) -> list[Grant]:
        cat = catalog()
        try:
            assignments = list(self._pages(f"{GRAPH}/servicePrincipals/{sp_id}/appRoleAssignments"))
        except CallError as exc:
            ctx.notes.append(f"Couldn't read app role assignments ({exc.code}).")
            return []
        roles: dict[str, dict[str, str]] = {}
        grants = []
        for a in assignments:
            res = str(a["resourceId"])
            if res not in roles:
                body = self.src.get(
                    f"{GRAPH}/servicePrincipals/{res}", {"$select": "id,displayName,appRoles"}
                ).body
                roles[res] = {str(r["id"]): str(r["value"]) for r in body.get("appRoles", [])}
            name = roles[res].get(str(a["appRoleId"]), f"unknown app role {a['appRoleId']}")
            entry = cat.app_roles.get(name.lower())
            grants.append(
                Grant(
                    permission=name,
                    scope=str(a.get("resourceDisplayName", res)),
                    via="application permission (app role)",
                    grade=Grade.CONFIRMED,
                    tier0=bool(entry and entry.tier0),
                    note=entry.why if entry else None,
                )
            )
        return grants

    def _directory_roles(self, sp_id: str, ctx: Ctx) -> list[Grant]:
        cat = catalog()
        grants = []
        for path, grade, via in (
            ("roleAssignments", Grade.CONFIRMED, "directory role"),
            (
                "roleEligibilitySchedules",
                Grade.POSSIBLE,
                "eligible directory role (needs activation)",
            ),
        ):
            try:
                items = list(
                    self._pages(
                        f"{GRAPH}/roleManagement/directory/{path}",
                        {"$filter": f"principalId eq '{sp_id}'", "$expand": "roleDefinition"},
                    )
                )
            except CallError as exc:
                ctx.notes.append(f"Couldn't read directory {path} ({exc.code}).")
                continue
            for item in items:
                name = str((item.get("roleDefinition") or {}).get("displayName", "unknown role"))
                entry = cat.directory_roles.get(name.lower())
                grants.append(
                    Grant(
                        permission=name,
                        scope=str(item.get("directoryScopeId", "/")),
                        via=via,
                        grade=grade,
                        tier0=bool(entry and entry.tier0),
                        note=entry.why if entry else None,
                    )
                )
        return grants

    def _resource_graph(self, query: str) -> list[dict[str, Any]]:
        body = self.src.request(
            "POST",
            RESOURCE_GRAPH,
            params={"api-version": RESOURCE_GRAPH_VERSION},
            body={"query": query},
        ).body
        return list((body or {}).get("data", []))

    def _azure_rbac(self, sp_id: str, ctx: Ctx) -> list[Grant]:
        cat = catalog()
        query = rbac_query(sp_id)
        try:
            rows = self._resource_graph(query)
        except CallError as exc:
            ctx.notes.append(f"Azure RBAC wasn't checked ({exc.code}); Azure reach is unknown.")
            return []
        grants = []
        for row in rows:
            name = str(row.get("roleName") or "unknown role")
            scope = str(row.get("scope", ""))
            if row.get("subscriptionId"):
                self.subscriptions.add(str(row["subscriptionId"]))
            entry = cat.azure_roles.get(name.lower())
            tier0 = bool(entry and entry.tier0)
            if entry and entry.subscription_or_higher:
                tier0 = scope_is_subscription_or_higher(scope)
            grants.append(
                Grant(
                    permission=name,
                    scope=scope,
                    via="Azure RBAC",
                    grade=Grade.CONFIRMED,
                    tier0=tier0,
                    note=entry.why if entry else None,
                )
            )
        # Legacy Key Vault access policies.
        try:
            for row in self._resource_graph(kv_query(sp_id)):
                perms = [str(s).lower() for s in (row.get("secrets") or [])]
                if row.get("subscriptionId"):
                    self.subscriptions.add(str(row["subscriptionId"]))
                if perms:
                    grants.append(
                        Grant(
                            permission=f"Key Vault secrets: {', '.join(sorted(perms))}",
                            scope=str(row.get("id")),
                            via="Key Vault access policy",
                            grade=Grade.CONFIRMED,
                            tier0="get" in perms or "list" in perms,
                        )
                    )
        except CallError as exc:
            ctx.notes.append(f"Key Vault access policies weren't checked ({exc.code}).")
        return grants

    def _owned_objects(self, sp_id: str, ctx: Ctx) -> list[Grant]:
        try:
            owned = list(
                self._pages(
                    f"{GRAPH}/servicePrincipals/{sp_id}/ownedObjects",
                    {"$select": "id,displayName,appId"},
                )
            )
        except CallError as exc:
            ctx.notes.append(f"Couldn't read owned objects ({exc.code}).")
            return []
        grants = []
        for o in owned:
            kind = str(o.get("@odata.type", "")).rsplit(".", 1)[-1]
            if kind not in {"application", "servicePrincipal"}:
                continue
            grants.append(
                Grant(
                    permission=f"owner of {kind}",
                    scope=f"{o.get('displayName')} ({o.get('appId') or o.get('id')})",
                    via="owned object",
                    grade=Grade.POSSIBLE,
                    tier0=True,
                    note="an owner can add a credential and act as that app; check its grants "
                    "with reflex explain --app-id",
                )
            )
        return grants

    # -- Trace --------------------------------------------------------------------------

    def trace(self, ref: CredentialRef, ident: Identity, ctx: Ctx) -> list[Event]:
        app_id = str(self.app["appId"])
        events = self._signins(app_id, ctx)
        events += self._audits(app_id, ctx)
        events += self._activity(app_id, ctx)
        ctx.notes.append(SIGNIN_RETENTION_NOTE)
        return events

    def _signins(self, app_id: str, ctx: Ctx) -> list[Event]:
        if self.workspace_id and self.key_id:
            return self._signins_workspace(app_id, ctx)
        start = odata_time(ctx.window_start)
        params = {
            "$filter": f"appId eq '{app_id}' and createdDateTime ge {start} and "
            "signInEventTypes/any(t: t eq 'servicePrincipal')",
            "$top": "999",
        }
        try:
            rows = list(self._pages(f"{BETA}/auditLogs/signIns", params))
        except CallError as exc:
            ctx.coverage.append(
                SourceCoverage(
                    source="entra:signIns",
                    available=False,
                    reason=f"{exc.code}: sign-in logs need Entra P1 or P2 and AuditLog.Read.All.",
                )
            )
            return []
        # servicePrincipalCredentialKeyId is beta-only and not filterable, so match it here.
        # TODO(verify): the docs say "key credential"; check client-secret sign-ins fill it.
        narrowed = [r for r in rows if "servicePrincipalCredentialKeyId" in r]
        if self.key_id and narrowed:
            rows = [r for r in rows if r.get("servicePrincipalCredentialKeyId") == self.key_id]
        elif rows:
            ctx.notes.append(
                "Sign-ins are for the whole app, not narrowed to this secret: Graph didn't "
                "return the credential key ID. Use --workspace for exact matching."
            )
        events = [self._signin_event(r, "createdDateTime", "ipAddress") for r in rows]
        ctx.coverage.append(_coverage("entra:signIns", ctx, events))
        return events

    def _signins_workspace(self, app_id: str, ctx: Ctx) -> list[Event]:
        query = (
            "AADServicePrincipalSignInLogs"
            f" | where TimeGenerated between (datetime({odata_time(ctx.window_start)})"
            f" .. datetime({odata_time(ctx.now)}))"
            f" | where AppId == '{app_id}'"
            f" | where ServicePrincipalCredentialKeyId == '{self.key_id}'"
            " | project TimeGenerated, IPAddress, ResultType, ResourceDisplayName, Id"
        )
        try:
            body = self.src.post(
                f"{LOG_ANALYTICS}/{self.workspace_id}/query", {"query": query}
            ).body
        except CallError as exc:
            ctx.coverage.append(
                SourceCoverage(
                    source="workspace:AADServicePrincipalSignInLogs",
                    available=False,
                    reason=exc.code,
                )
            )
            return []
        table = (body or {}).get("tables", [{}])[0]
        cols = [c["name"] for c in table.get("columns", [])]
        rows = [dict(zip(cols, r, strict=False)) for r in table.get("rows", [])]
        events = [
            self._signin_event(
                {
                    "createdDateTime": r["TimeGenerated"],
                    "ipAddress": r.get("IPAddress"),
                    "status": {"errorCode": int(r.get("ResultType") or 0)},
                    "resourceDisplayName": r.get("ResourceDisplayName"),
                    "id": r.get("Id"),
                },
                "createdDateTime",
                "ipAddress",
            )
            for r in rows
        ]
        ctx.coverage.append(
            _coverage("workspace:AADServicePrincipalSignInLogs", ctx, events, retention=None)
        )
        return events

    def _signin_event(self, r: dict[str, Any], time_key: str, ip_key: str) -> Event:
        return signin_event(r, self.key_id, time_key=time_key, ip_key=ip_key)

    def _audits(self, app_id: str, ctx: Ctx) -> list[Event]:
        params = {
            "$filter": f"initiatedBy/app/appId eq '{app_id}' and "
            f"activityDateTime ge {odata_time(ctx.window_start)}",
            "$top": "999",
        }
        try:
            self.raw_audits = list(self._pages(f"{GRAPH}/auditLogs/directoryAudits", params))
        except CallError as exc:
            ctx.coverage.append(
                SourceCoverage(source="entra:directoryAudits", available=False, reason=exc.code)
            )
            return []
        events = []
        for a in self.raw_audits:
            targets = a.get("targetResources") or [{}]
            events.append(
                Event(
                    time=parse_time(a["activityDateTime"]),
                    source="entra:directoryAudits",
                    action=f"entra:{a.get('activityDisplayName', 'Unknown')}",
                    target=targets[0].get("displayName") or targets[0].get("id"),
                    result=Result.SUCCESS if a.get("result") == "success" else Result.ERROR,
                    credential_id=self.key_id,
                    raw_ref=f"audit:{a.get('id')}",
                )
            )
        ctx.coverage.append(_coverage("entra:directoryAudits", ctx, events))
        return events

    def _activity(self, app_id: str, ctx: Ctx) -> list[Event]:
        if not self.subscriptions:
            ctx.coverage.append(
                SourceCoverage(
                    source="azure:ActivityLog",
                    available=False,
                    reason="No Azure role assignments found, so no subscription to read.",
                )
            )
            return []
        events = []
        failed = []
        for sub in sorted(self.subscriptions):
            flt = (
                f"eventTimestamp ge '{odata_time(ctx.window_start)}' and "
                f"eventTimestamp le '{odata_time(ctx.now)}'"
            )
            try:
                rows = list(
                    self._pages(
                        f"{ARM}/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/"
                        "management/values",
                        {"api-version": ACTIVITY_LOG_VERSION, "$filter": flt},
                    )
                )
            except CallError as exc:
                failed.append(f"{sub} ({exc.code})")
                continue
            sp_id = str(self.sp["id"]) if self.sp.get("id") else None
            for r in rows:
                if not activity_by(r, app_id, sp_id):
                    continue
                status = str((r.get("status") or {}).get("value", ""))
                if status not in {"Succeeded", "Failed"}:
                    continue  # Started/Accepted duplicates of the same operation
                self.raw_activity.append(r)
                op = str((r.get("operationName") or {}).get("value", "Unknown"))
                events.append(
                    Event(
                        time=parse_time(r["eventTimestamp"]),
                        source="azure:ActivityLog",
                        action=f"azure:{op}",
                        target=r.get("resourceId"),
                        result=Result.SUCCESS if status == "Succeeded" else Result.ERROR,
                        ip=(r.get("httpRequest") or {}).get("clientIpAddress"),
                        credential_id=self.key_id,
                        raw_ref=f"activity:{r.get('eventDataId')}",
                    )
                )
        cov = _coverage("azure:ActivityLog", ctx, events, retention=90)
        if failed:
            cov.reason = "Failed for " + ", ".join(failed)
            cov.available = len(failed) < len(self.subscriptions)
        ctx.coverage.append(cov)
        return events

    # -- Children -------------------------------------------------------------------------

    def children(self, ident: Identity, events: list[Event], ctx: Ctx) -> list[Child]:
        cat = catalog()
        out: dict[tuple[str, str], Child] = {}
        for a in self.raw_audits:
            kind = audit_kind(str(a.get("activityDisplayName", "")), cat.children_audit)
            if not kind or a.get("result") != "success":
                continue
            target = (a.get("targetResources") or [{}])[0]
            cid = str(target.get("displayName") or target.get("id"))
            out.setdefault(
                (kind, cid),
                Child(
                    kind=kind,
                    id=cid,
                    created_at=parse_time(a["activityDateTime"]),
                    created_by=f"entra:{a.get('activityDisplayName')}",
                    detail=str(target.get("id")) if target.get("id") else None,
                ),
            )
        for r in self.raw_activity:
            op = str((r.get("operationName") or {}).get("value", ""))
            kind = cat.children_azure.get(op.lower())
            if not kind or (r.get("status") or {}).get("value") != "Succeeded":
                continue
            cid = str(r.get("resourceId"))
            out.setdefault(
                (kind, cid),
                Child(
                    kind=kind,
                    id=cid,
                    created_at=parse_time(r["eventTimestamp"]),
                    created_by=f"azure:{op}",
                ),
            )
        return list(out.values())

    # -- Next moves -------------------------------------------------------------------------

    def next_moves(self, ident: Identity, children: list[Child], ctx: Ctx) -> list[str]:
        app_id = self.app.get("appId", "<appId>")
        moves = [
            f"# Run as an admin of tenant {ident.account}.",
            "# 1. Stop sign-ins now (reversible):",
            f"az ad sp update --id {app_id} --set accountEnabled=false",
        ]
        if self.key_id:
            moves += [
                "# 2. Remove the leaked secret (tokens already issued live until they expire, "
                "about an hour):",
                f"az ad app credential delete --id {app_id} --key-id {self.key_id}",
            ]
        for c in children:
            if c.kind in {"sp_credential", "app_credential"}:
                moves.append(
                    f"# Review credentials added to {c.id}: az ad app credential list --id "
                    f"{c.detail or c.id}"
                )
            else:
                moves.append(f"# Review and remove {c.kind} {c.id}, created by this app.")
        return moves


def signin_event(
    r: dict[str, Any],
    credential_id: str | None,
    *,
    time_key: str = "createdDateTime",
    ip_key: str = "ipAddress",
) -> Event:
    """A service principal sign-in (Graph shape) as an Event."""
    code = int((r.get("status") or {}).get("errorCode") or 0)
    result = (
        Result.SUCCESS if code == 0 else Result.DENIED if code in BAD_SECRET_CODES else Result.ERROR
    )
    return Event(
        time=parse_time(r[time_key]),
        source="entra:signIns",
        action="entra:ServicePrincipalSignIn",
        target=r.get("resourceDisplayName"),
        result=result,
        ip=r.get(ip_key),
        credential_id=credential_id,
        principal=r.get("appId"),
        raw_ref=f"signin:{r.get('id')}",
    )


def rbac_query(sp_id: str) -> str:
    """Azure role assignments for a principal, with role names. The join on a lowercased
    roleDefinitionId follows Microsoft's authorizationresources announcement.
    TODO(verify): properties.roleName, and whether a built-in role's ID carries a subscription
    prefix on the assignment but not on the definition."""
    return (
        "authorizationresources"
        " | where type =~ 'microsoft.authorization/roleassignments'"
        f" | where tostring(properties.principalId) =~ '{sp_id}'"
        " | extend roleDefinitionId = tolower(tostring(properties.roleDefinitionId)),"
        " scope = tostring(properties.scope)"
        " | join kind=leftouter (authorizationresources"
        " | where type =~ 'microsoft.authorization/roledefinitions'"
        " | extend roleDefinitionId = tolower(id), roleName = tostring(properties.roleName)"
        " | project roleDefinitionId, roleName) on roleDefinitionId"
        " | project scope, roleName, subscriptionId"
    )


def kv_query(sp_id: str) -> str:
    """Legacy Key Vault access policies naming a principal. Paths follow the ARM schema
    (properties.accessPolicies[].objectId, .permissions.secrets); vaults using RBAC ignore their
    access policies. TODO(verify): the same paths in Resource Graph's resources table."""
    return (
        "resources | where type =~ 'microsoft.keyvault/vaults'"
        " | where tobool(properties.enableRbacAuthorization) != true"
        " | mv-expand p = properties.accessPolicies"
        f" | where tostring(p.objectId) =~ '{sp_id}'"
        " | project id, secrets = p.permissions.secrets, subscriptionId"
    )


def _matching(app: dict[str, Any], hint: str) -> list[dict[str, Any]]:
    return [c for c in app.get("passwordCredentials") or [] if c.get("hint") == hint]


def _coverage(
    source: str, ctx: Ctx, events: list[Event], *, retention: int | None = 30
) -> SourceCoverage:
    start = ctx.window_start
    if retention is not None:
        start = max(start, ctx.now - timedelta(days=retention))
    return SourceCoverage(
        source=source,
        available=True,
        retention_days=retention,
        window_start=start,
        window_end=ctx.now,
        newest_event=max((e.time for e in events), default=None),
    )
