"""Every integration a vendor holds in your estate (BUILD_PLAN 26.2, goal 1).

``reflex vendor grants`` reads exports the operator makes (docs/vendor.md gives the commands)
and writes one inventory: per grant, its platform, app, publisher, permissions, a reach class,
who consented, and when it was last used.

Reach classes, from most to least:
- ``admin``: it can make credentials or change who can do what (an Entra app that can add
  secrets to apps or grant roles; a GitHub app that can change workflows, secrets or settings;
  a Salesforce app with ``full``).
- ``write``: it can change data.
- ``read-all``: it reads whole data sets: all mail, all files, every user, every repository.
- ``read``: narrower reads.
- ``unknown``: the export doesn't say what it can do. Unknown is never read as harmless.

A platform not given is a gap. Nothing here calls Graph, GitHub or Salesforce.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.text import defanged, md_text

SCHEMA = 1
GRANTS_FILE = "grants.json"
REACH = ("admin", "write", "read-all", "read", "unknown")
_RANK = {r: i for i, r in enumerate(REACH)}
UNUSED = timedelta(days=90)

# Tenants that own Microsoft's own first-party apps. TODO(verify): Microsoft documents its
# first-party app owner tenants; re-check before each release.
MICROSOFT_TENANTS = frozenset(
    {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
)

# Microsoft Graph permissions that make credentials or change who can do what.
# TODO(verify): permission names against the Microsoft Graph permissions reference.
ENTRA_ADMIN = frozenset(
    {
        "Application.ReadWrite.All",
        "Application.ReadWrite.OwnedBy",
        "AppRoleAssignment.ReadWrite.All",
        "DelegatedPermissionGrant.ReadWrite.All",
        "Directory.ReadWrite.All",
        "Directory.AccessAsUser.All",
        "RoleManagement.ReadWrite.Directory",
        "Policy.ReadWrite.ConditionalAccess",
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
    }
)
# GitHub app permissions that reach secrets, workflows or settings: a workflow pushed with them
# reads every secret the repository has. TODO(verify): GitHub App permission names.
GITHUB_ADMIN = frozenset(
    {
        "administration",
        "secrets",
        "workflows",
        "organization_administration",
        "organization_secrets",
        "members",
        "actions",
        "environments",
    }
)
# Salesforce OAuth scopes. TODO(verify): scope names in Salesforce's OAuth scopes reference.
SALESFORCE_ADMIN = frozenset({"full"})
SALESFORCE_READ_ALL = frozenset({"api", "web", "visualforce", "cdp_query_api"})


@dataclass
class Grant:
    platform: str
    app_id: str
    name: str
    publisher: str | None = None
    publisher_id: str | None = None
    owner: str = "third-party"  # third-party, own, microsoft, unknown
    permissions: set[str] = field(default_factory=set)
    reach: str = "unknown"
    reach_why: str = ""
    consent: set[str] = field(default_factory=set)
    users: int = 0
    created: datetime | None = None
    last_used: datetime | None = None
    enabled: bool | None = None
    object_id: str | None = None
    refresh: bool = False  # it holds a refresh token, or can ask for one

    @property
    def id(self) -> str:
        return f"{self.platform}:{self.app_id}"


def _raise(g: Grant, reach: str, why: str) -> None:
    if _RANK[reach] < _RANK[g.reach]:
        g.reach, g.reach_why = reach, why


# -- Entra --------------------------------------------------------------------------------------


def _items(data: Any) -> list[dict[str, Any]]:
    """Graph lists come as ``{"value": [...]}``; a bare list is accepted too."""
    items = data.get("value", []) if isinstance(data, dict) else data
    return [x for x in items or [] if isinstance(x, dict)]


def _time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _entra_reach(g: Grant, perm: str, application: bool) -> None:
    if perm in ENTRA_ADMIN:
        _raise(g, "admin", f"{perm}: it can make credentials or change who can do what")
    elif "ReadWrite" in perm or perm.endswith(".Send"):
        _raise(g, "write", f"{perm}")
    elif application and ".Read" in perm:
        _raise(g, "read-all", f"{perm} as the app itself: every user's data in the tenant")
    elif ".Read" in perm and perm.endswith(".All"):
        _raise(g, "read-all", f"{perm} for each user who consented")
    elif perm not in {"openid", "profile", "email", "offline_access"}:
        _raise(g, "read", perm)


def read_entra(folder: Path, tenant: str | None) -> tuple[list[Grant], list[str]]:
    """``servicePrincipals.json``, ``oauth2PermissionGrants.json`` and, if given,
    ``appRoleAssignments.json`` and ``signInActivity.json``: Graph responses, as exported."""
    gaps: list[str] = []
    sps = _items(json.loads((folder / "servicePrincipals.json").read_text("utf-8")))
    by_object: dict[str, Grant] = {}
    roles: dict[str, dict[str, str]] = {}  # resource object ID -> app role ID -> value
    for sp in sps:
        roles[str(sp.get("id"))] = {
            str(r.get("id")): str(r.get("value"))
            for r in sp.get("appRoles") or []
            if isinstance(r, dict)
        }
        owner_tenant = sp.get("appOwnerOrganizationId")
        if owner_tenant in MICROSOFT_TENANTS:
            owner = "microsoft"
        elif tenant and owner_tenant == tenant:
            owner = "own"
        elif owner_tenant:
            owner = "third-party"
        else:
            owner = "unknown"
        verified = sp.get("verifiedPublisher") or {}
        g = Grant(
            platform="entra",
            app_id=str(sp.get("appId")),
            name=str(sp.get("displayName") or sp.get("appId")),
            publisher=verified.get("displayName") or sp.get("publisherName"),
            publisher_id=verified.get("verifiedPublisherId") or owner_tenant,
            owner=owner,
            enabled=sp.get("accountEnabled"),
            object_id=str(sp.get("id")),
            created=_time(sp.get("createdDateTime")),
        )
        by_object[g.object_id or ""] = g
    if not tenant:
        gaps.append("no Entra tenant ID: own apps can't be told from third-party ones")
    grants_path = folder / "oauth2PermissionGrants.json"
    if grants_path.exists():
        for pg in _items(json.loads(grants_path.read_text("utf-8"))):
            client = by_object.get(str(pg.get("clientId")))
            if client is None:
                continue
            for perm in str(pg.get("scope") or "").split():
                client.permissions.add(perm)
                client.refresh |= perm == "offline_access"
                _entra_reach(client, perm, application=False)
            if pg.get("consentType") == "AllPrincipals":
                client.consent.add("admin, for every user")
            else:
                client.users += 1
                client.consent.add("users")
    else:
        gaps.append("no oauth2PermissionGrants.json: delegated permissions are unknown")
    roles_path = folder / "appRoleAssignments.json"
    if roles_path.exists():
        for ra in _items(json.loads(roles_path.read_text("utf-8"))):
            holder = by_object.get(str(ra.get("principalId")))
            if holder is None:
                continue
            value = roles.get(str(ra.get("resourceId")), {}).get(str(ra.get("appRoleId")))
            perm = value or f"app role {ra.get('appRoleId')} (resource not exported)"
            holder.permissions.add(perm)
            holder.consent.add("admin, as the app itself")
            if value:
                _entra_reach(holder, value, application=True)
    else:
        gaps.append("no appRoleAssignments.json: application permissions are unknown")
    # TODO(verify): servicePrincipalSignInActivity field names (appId, lastSignInActivity).
    activity = folder / "signInActivity.json"
    if activity.exists():
        last = {
            str(a.get("appId")): _time(
                (a.get("lastSignInActivity") or {}).get("lastSignInDateTime")
            )
            for a in _items(json.loads(activity.read_text("utf-8")))
        }
        for g in by_object.values():
            g.last_used = last.get(g.app_id)
    else:
        gaps.append("no signInActivity.json: last use of Entra apps is unknown")
    return list(by_object.values()), gaps


# -- GitHub -------------------------------------------------------------------------------------


def read_github(path: Path) -> tuple[list[Grant], list[str]]:
    """``gh api /orgs/ORG/installations``: the org's GitHub App installations."""
    data = json.loads(path.read_text("utf-8"))
    items = data.get("installations", []) if isinstance(data, dict) else data
    out = []
    for inst in items if isinstance(items, list) else []:
        if not isinstance(inst, dict):
            continue
        g = Grant(
            platform="github",
            app_id=str(inst.get("app_slug") or inst.get("app_id")),
            name=str(inst.get("app_slug") or inst.get("app_id")),
            # The installations list doesn't name the app's owner; ``gh api /apps/SLUG`` does,
            # and an ``app_owner`` field added from it is read.
            publisher=inst.get("app_owner"),
            publisher_id=str(inst.get("app_id")) if inst.get("app_id") else None,
            object_id=str(inst.get("id")),
            created=_time(inst.get("created_at")),
            enabled=inst.get("suspended_at") is None,
            consent={"org owner, at install"},
        )
        org = (inst.get("account") or {}).get("login")
        if not g.publisher:
            g.owner = "unknown"
        elif g.publisher == org:
            g.owner = "own"
        every = inst.get("repository_selection") == "all"
        for perm, level in sorted((inst.get("permissions") or {}).items()):
            g.permissions.add(f"{perm}:{level}")
            if perm in GITHUB_ADMIN and level == "write":
                _raise(g, "admin", f"{perm}:write: it reaches workflows, secrets or settings")
            elif level in {"write", "admin"}:
                _raise(g, "write", f"{perm}:{level}")
            elif every and perm == "contents":
                _raise(g, "read-all", "contents:read on every repository")
            else:
                _raise(g, "read", f"{perm}:{level}")
        out.append(g)
    gaps = [
        "GitHub OAuth apps are not listed: GitHub's API lists OAuth app access per user, not "
        "per org"
    ]
    return out, gaps


# -- Salesforce ---------------------------------------------------------------------------------


def read_salesforce(path: Path) -> tuple[list[Grant], list[str]]:
    """``sf data query --json`` over OauthToken: one row per user's token for an app.
    TODO(verify): OauthToken field names (AppName, UserId, LastUsedDate, UseCount, CreatedDate)
    against Salesforce's object reference. A ``Scopes`` column, if the operator adds one from
    the connected app's settings, gives reach; without it reach is unknown."""
    data = json.loads(path.read_text("utf-8"))
    rows = ((data.get("result") or {}).get("records") if isinstance(data, dict) else data) or []
    by_app: dict[str, Grant] = {}
    unscoped = False
    for r in rows:
        if not isinstance(r, dict) or not r.get("AppName"):
            continue
        name = str(r["AppName"])
        g = by_app.setdefault(
            name,
            # OauthToken doesn't say who made the app: owner unknown, never assumed own.
            Grant(
                platform="salesforce", app_id=name, name=name, owner="unknown", consent={"users"}
            ),
        )
        g.users += 1
        g.refresh = True  # an OauthToken row is a refresh token
        created, used = _time(r.get("CreatedDate")), _time(r.get("LastUsedDate"))
        if created and (g.created is None or created < g.created):
            g.created = created
        if used and (g.last_used is None or used > g.last_used):
            g.last_used = used
        scopes = r.get("Scopes")
        if not scopes:
            unscoped = True
            continue
        for s in str(scopes).replace(",", " ").split():
            g.permissions.add(s)
            if s in SALESFORCE_ADMIN:
                _raise(g, "admin", "full: everything its user can do, including setup")
            elif s in SALESFORCE_READ_ALL:
                _raise(g, "read-all", f"{s}: every record its user can see")
            elif s != "refresh_token":
                _raise(g, "read", s)
    for g in by_app.values():
        if g.reach == "unknown":
            g.reach_why = "the export has no scopes: assume it reads what its users can"
    gaps = (
        ["Salesforce scopes not exported for some apps: their reach is unknown"] if unscoped else []
    )
    return list(by_app.values()), gaps


# -- The inventory ------------------------------------------------------------------------------


def risks(g: Grant, now: datetime) -> list[str]:
    out = []
    if g.reach == "admin" and g.owner in {"third-party", "unknown"}:
        who = "a third party" if g.owner == "third-party" else "an app of unknown owner"
        out.append(f"admin reach held by {who}")
    if g.last_used is not None and now - g.last_used > UNUSED:
        out.append(f"unused for {(now - g.last_used).days} days")
    return out


def inventory(
    *,
    entra: Path | None = None,
    tenant: str | None = None,
    github: Path | None = None,
    salesforce: Path | None = None,
    now: datetime,
) -> dict[str, Any]:
    grants: list[Grant] = []
    gaps: list[str] = []
    for given, name, read in (
        (entra, "Entra", lambda p: read_entra(p, tenant)),
        (github, "GitHub", read_github),
        (salesforce, "Salesforce", read_salesforce),
    ):
        if given is None:
            gaps.append(f"no {name} export: its integrations are not listed")
            continue
        found, more = read(given)
        grants += found
        gaps += more
    microsoft = sum(g.owner == "microsoft" for g in grants)
    grants = [g for g in grants if g.owner != "microsoft"]
    grants.sort(key=lambda g: (g.platform, _RANK[g.reach], g.name.lower(), g.app_id))
    return {
        "schema": SCHEMA,
        "kind": "vendor-grants",
        "reflex_version": __version__,
        "made_at": now.isoformat(),
        "inputs": {
            "entra": entra is not None,
            "github": github is not None,
            "salesforce": salesforce is not None,
        },
        "gaps": sorted(set(gaps)),
        "microsoft_apps": microsoft,
        "grants": [_row(g, now) for g in grants],
    }


def _row(g: Grant, now: datetime) -> dict[str, Any]:
    return {
        "id": defanged(g.id),
        "platform": g.platform,
        "app_id": defanged(g.app_id),
        "name": defanged(g.name),
        "publisher": defanged(g.publisher) if g.publisher else None,
        "publisher_id": defanged(g.publisher_id) if g.publisher_id else None,
        "owner": g.owner,
        "permissions": sorted(defanged(p) for p in g.permissions),
        "reach": g.reach,
        "reach_why": defanged(g.reach_why, 300),
        "consent": sorted(g.consent),
        "users": g.users,
        "refresh": g.refresh,
        "created": g.created.isoformat() if g.created else None,
        "last_used": g.last_used.isoformat() if g.last_used else None,
        "enabled": g.enabled,
        "object_id": defanged(g.object_id) if g.object_id else None,
        "risks": risks(g, now),
    }


def render_md(data: dict[str, Any]) -> str:
    rows = data["grants"]
    third = [g for g in rows if g["owner"] in {"third-party", "unknown"}]
    lines = [
        "# Integrations",
        "",
        f"{len(rows)} grant(s), {len(third)} from third parties or of unknown owner; "
        f"{data['microsoft_apps']} of Microsoft's own apps not listed. Reach: "
        + ", ".join(f"{sum(g['reach'] == r for g in rows)} {r}" for r in REACH)
        + ".",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    risky = [g for g in rows if g["risks"]]
    if risky:
        lines += ["## Standing risks", ""]
        lines += [
            f"- {md_text(g['name'])} ({g['platform']}): {'; '.join(g['risks'])}" for g in risky
        ]
        lines.append("")
    lines += [
        "## Grants",
        "",
        "| Platform | App | Publisher | Owner | Reach | Why | Last used |",
        "|---|---|---|---|---|---|---|",
    ]
    for g in rows:
        lines.append(
            f"| {g['platform']} | {md_text(g['name'])} | {md_text(g['publisher'] or '')} "
            f"| {g['owner']} | {g['reach']} | {md_text(g['reach_why'], 200)} "
            f"| {g['last_used'] or 'unknown'} |"
        )
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    js, md = out / GRANTS_FILE, out / "grants.md"
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    md.write_text(render_md(data), encoding="utf-8", newline="\n")
    return js, md


def read(folder: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((folder / GRANTS_FILE).read_text("utf-8"))
    return data
